# Configuration and CLI

Ordinary ManyFW commands are read-only policy coordination. The separately
opted-in experimental Apply below (`--experimental`; on a real host since the
owner decision of 2026-12-09) changes only verified ManyFW-owned nftables
state; it does not modify foreign managers' objects or prove internet
reachability.

The latest published version is v0.4.0, whose Apply is experimental and limited
to marked disposable KVM guests; v0.3.0 and earlier are read-only. Since the
owner decision of 2026-12-09, this checkout's Apply no longer requires a
guest: it runs on a real host, behind `--experimental` (see
[ADR-0007](adr/0007-host-enforcement.md)); a release still has to ship it.

The expanded Linux INPUT execution target is specified once in
[issue #24](specs/issue-24-linux-enforcement.md): exact source interfaces,
source CIDRs and resolved local Host `host_address` destination matches,
TCP/UDP ports, ICMP/ICMPv6,
allow/deny defaults, deny authority against external accept, and allow's
inability to override external drop. The bounded experimental INPUT subset was
validated with candidate-bound packet/recovery evidence and reviewed as
recorded in ADR-0005; this does not authorize production or claim universal
Linux path coverage.
OUTPUT remains unsupported. FORWARD is an accepted experimental execution
scope only for explicit deny rules for published Docker services (#51
amendment, accepted 2026-12-03): an owned accept-policy chain accepts
established/related traffic first, then drops matching published flows by
their conntrack original publication (`ct status dnat`, original host address
when named, host port, protocol). For schema v1 plans, FORWARD allows,
FORWARD default actions, and OUTPUT rules remain refused; schema v2 plans
FORWARD allows and the FORWARD default (#65 stage 2, below) and OUTPUT
rules of `host:` sources (#65 stage 3, below), experimental (the guest
restriction was lifted by the owner on 2026-12-09). The earlier
`experimental-forward` build feature is gone: the default build applies these
drops under the same root, supervisor, and confirmation gates as INPUT
rules. This
experimental behavior was accepted on 2026-12-03 for disposable KVM guests
only, on its own disposable-KVM evidence and Architecture/Security review; it
did not inherit the earlier INPUT-only evidence or authorization. The
governing decision and its residual risks are in
[ADR-0005](adr/0005-scoped-experimental-nftables-apply.md#amendment-acceptance-2026-12-03)
and the [nftables-by-default spec](specs/nftables-by-default.md). Schema
details below describe that accepted experimental shape, not broader
acceptance. In schema v1, CIDR
selectors remain source-only; arbitrary destination CIDRs are unsupported and
refused. [Schema version 2](#schema-version-2) adds destination CIDRs and
other shapes; the planner plans those of #65 stages 2 (INPUT and FORWARD)
and 3 (OUTPUT) and refuses the others until the stage that implements them.

## Schema version

The policy schema is TOML `version = 1` or `version = 2`. Both versions are
experimental and may receive breaking validation changes before a public
stable contract exists. Version 1 keeps its exact semantics, refusals and
output; version 2 is defined by [ADR-0007](adr/0007-host-enforcement.md#4-policy-model-schema-version-2)
and specified [below](#schema-version-2). Any other integer version is an
`UnsupportedSchema` error, decided from the top-level `version` before any
other field is decoded (so `version = 3` with `[[nat]]` is unsupported, not
an unknown field). The Rust TOML parser follows the current TOML
specification, but the parser version does not change the ManyFW policy
schema version.

Unknown fields are rejected. A policy must explicitly declare its behavior for
traffic that matches no rule:

```toml
version = 1
default_action = "deny"
```

`default_action` accepts `allow`, `deny`, or `reject`. Omitting it is an
impassable migration error; ManyFW never silently chooses a default.

## Canonical policy model

Explicit rules are the canonical representation:

```toml
version = 1
default_action = "deny"

[zones.tailscale]
interfaces = ["tailscale0"]

[[rules]]
id = "postgres-tailscale"
source = "zone:tailscale"
destination = "docker:postgres"
ports = [5432, "6000-6010"]
protocol = "tcp"
action = "allow"
priority = 100
```

Each canonical rule has a required unique `id`, source and destination
selectors, a strict protocol, a protocol-appropriate port scope, an action,
and a required non-negative priority.

The conceptual normalized shape is:

```text
NormalizedPolicy {
  default_action: Action,
  zones: ordered zones,
  rules: ordered normalized rules,
  nat: ordered NAT entries (schema v2 only; omitted from JSON when empty),
  diagnostics: ordered non-blocking diagnostics,
}
```

The normalized policy is independent of TOML table order and is suitable for
comparison and future serialization. It is not an executable firewall plan.

## Selectors

Canonical selectors use an explicit type prefix:

- `zone:<name>` — a declared network zone;
- `cidr:<CIDR>` — an IPv4 or IPv6 network/address;
- `identity:<stable-id>` — a verifiable logical identity;
- `docker:<stable-service-id>` — a Docker service identified by stable metadata;
- `host:<stable-host-id>` — a host resource managed by ManyFW;
- `any` (schema v2 only) — a reserved bare selector meaning every IPv4 and
  IPv6 address.

The valid positions are:

| Selector | v1 source | v1 destination | v2 source | v2 destination |
| --- | --- | --- | --- | --- |
| `zone:` | yes | no | yes | yes |
| `cidr:` | yes | no | yes | yes |
| `identity:` | yes | yes | yes | yes |
| `docker:` | no | yes | yes, `allow` only | yes |
| `host:` | no | yes | yes (traffic from the host itself) | yes |
| `any` | no (not a selector) | no | yes | only with a `host:` source |

Schema v2 also has two selectors that name no particular thing:
`host:published` (a destination) and `docker:*` (a source); see
[published ports and Docker lifecycle](#published-ports-and-docker-lifecycle-hostpublished-docker).

Position errors identify the selector, its position, and the allowed types.
Schema v2 also refuses a `host:` source with a `host:` destination
(local-to-local traffic) and a `docker:` source with a `docker:` destination
(container-to-container traffic is out of scope), as `InvalidSelectorPosition`.
Selectors are parsed into typed domain values; prefixes are not retained as
unvalidated arbitrary strings. Empty, unknown, malformed, or ambiguous
selectors fail validation. No selector is coerced into another type.

CIDRs are validated for IPv4 and IPv6 and normalized to their canonical network
representation. A host address becomes the corresponding host network. An
`icmp` rule cannot use an IPv6 CIDR, and an `icmpv6` rule cannot use an IPv4
CIDR.

`identity:` and `host:` can be structurally valid without being resolvable.
Resolution is a future discovery/planning capability. An unavailable identity
must never be replaced by an IP, broad CIDR, or `any` selector. Docker identity
must use explicit labels or stable project/service metadata, never a container
IP, generated instance name, or ephemeral container ID.

## Zones and interfaces

Zones declare network context and may contain IPv4/IPv6 subnets and interface
selectors. Interface selectors are either exact names or simple globs:

```toml
[zones.lan]
interfaces = ["eth0", "enp*"]
subnets = ["192.168.10.0/24", "2001:db8:10::/64"]
```

In schema v1 `interfaces` is required and non-empty. In schema v2 both
`interfaces` and `subnets` are optional, but a zone must list at least one
interface or subnet (an empty list counts as absent); when it lists both, a
packet must match both.

A zone without interfaces matches by subnet only. That is not new with v2:
a planner input (JSON) has always been able to carry such a zone, and
hand-built planner inputs and the KVM harness bundles use one, although v1
TOML cannot express it. The planner and Apply keep planning and applying it
for both versions; a compatibility test converts bundles the pre-v2 build
generated with one (`base_generated_v1_subnet_only_zone_bundles_still_convert`
in `crates/manyfw-test-harness/tests/bundles.rs`).

The domain supports `*` (zero or more characters) and `?` (one character), but
not regular expressions, character classes, shell expansion, or brace syntax.
Empty strings, whitespace, control characters, `/`, `..`, invalid Linux
interface names, and oversized exact names are rejected. Exact names obey the
Linux `IFNAMSIZ` limit; globs have a 128-byte limit.

Selectors are sorted and deduplicated while preserving exact-versus-glob type.
The core does not inspect the host. Runtime expansion belongs to discovery and
must report an unresolved selector rather than claiming isolation.

## Protocols and port scope

Schema v1 accepts only `tcp`, `udp`, `icmp`, and `icmpv6`.

- `tcp` and `udp` require exactly one of `ports` or `port_scope = "any"`.
- `icmp` represents IPv4 ICMP and has `PortScope::NotApplicable`.
- `icmpv6` represents IPv6 ICMP and has `PortScope::NotApplicable`.
- ICMP and ICMPv6 reject both `ports` and `port_scope`.
- Unknown protocol strings are errors.
- ICMP type/code filters are outside this issue.

Ports accept individual values and inclusive ranges:

```toml
ports = [5432, "6000-6010"]
```

Every port is between 1 and 65535. Empty lists, malformed values, inverted
ranges, and invalid bounds are errors. Normalization sorts ranges, removes
duplicates, and consolidates overlapping or adjacent ranges.

`port_scope = "any"` is explicit and produces a broad-scope warning,
particularly for `allow` rules. `ports` and `port_scope` together are always an
error. The typed domain distinguishes `NotApplicable`, `Any`, and `Specific`;
their serialization order is `NotApplicable < Any < Specific` and has no
firewall precedence meaning.

## Actions, priority, and conflicts

Actions are the typed values `allow`, `deny`, and `reject`:

- `allow` permits matching traffic;
- `deny` drops matching traffic silently;
- `reject` rejects matching traffic when a future backend supports it.

`priority` is a required `u32`; the lowest number has the highest precedence.
Declaration order never affects evaluation.

- Different actions at different priorities are valid; the higher-precedence
  rule wins.
- Different actions at the same priority are an error when overlap is proven.
- Exact semantic duplicates are errors, even when IDs differ.
- Same-action partial overlap at the same priority is valid.
- Non-overlapping rules never conflict.
- Provable full coverage by an equal-or-higher-precedence same-action rule may
  produce a `Redundant` warning.
- Symbolic selectors whose overlap cannot be determined produce
  `UnknownOverlap`; they are not treated as disjoint and future planning must
  resolve them before application.

Overlap analysis is deterministic for protocols, ports, and CIDRs. The core
does not query Docker, interfaces, or firewall state to resolve symbolic
selectors.

## Legacy service syntax

The existing service syntax remains temporarily recognized and deprecated:

```toml
version = 1
default_action = "deny"

[zones.tailscale]
interfaces = ["tailscale0"]

[services.postgres]
target = "docker:postgres"
allow = ["tailscale"]
protocol = "tcp"
ports = [5432]
priority = 1000
```

Legacy `allow` names are interpreted only as zone references and normalized to
canonical rules. The generated ID is stable, for example
`legacy.service.postgres.zone.tailscale`. Multiple zones produce independent
rules. Legacy rules must declare `protocol`, the appropriate port scope, and
`priority`; no protocol, port, or priority is inferred from Docker metadata,
image declarations, `EXPOSE`, or observed bindings.

Missing `default_action`, `protocol`, port scope, or priority produces the
impassable `LegacyMigrationRequired` error with the missing fields and a
suggested `[[rules]]` equivalent. A valid legacy conversion emits a
`LegacySyntax` warning. Legacy IDs share the global namespace with canonical
IDs, and collisions are errors. Legacy support may be removed only in a future
major schema version; schema v2 removes it.

## Schema version 2

Schema version 2 is the policy model of
[ADR-0007](adr/0007-host-enforcement.md) (#65). Stage 1 added its parsing,
validation, and normalization; stage 2 plans and applies its INPUT and
FORWARD shapes (chain derivation, FORWARD allows, the FORWARD default, and
connection state); stage 3 its OUTPUT shapes (`host:` sources, `any`
destinations, the owned output chain; see [OUTPUT](#output-adr-0007-44-45-48-65-stage-3));
stage 4 its `[[nat]]` entries (ManyFW's own nat chains and the accepts they
derive; see [NAT](#nat-adr-0007-47-65-stage-4)); stage 5 its `docker:`
sources (owned sets maintained by `manyfw docker-sync`; see [`docker:`
sources](#docker-sources-adr-0007-46-65-stage-5)). No selector shape is
blocked as not yet supported any more (see [Planning v2
policies](#planning-v2-policies)). Apply is experimental (`--experimental`)
and, by the owner decision of 2026-12-09, runs on real hosts.

```toml
version = 2
default_action = "deny"          # "allow" or "deny"

[zones.office]
subnets = ["198.51.100.0/24"]    # interfaces are optional in v2

[[rules]]
id = "ssh-office"
source = "zone:office"
destination = "host:self"
protocol = "tcp"
ports = [22]
action = "allow"
priority = 10

[[rules]]
id = "no-outbound-smtp"
source = "host:self"
destination = "any"
protocol = "tcp"
ports = [25]
action = "deny"
priority = 20

[[nat]]
id = "vpn-egress"
chain = "srcnat"
action = "masquerade"
source = "cidr:10.8.0.0/24"
destination = "any"
priority = 10
```

[`examples/manyfw-v2.toml`](../examples/manyfw-v2.toml) uses every v2
construct. Differences from v1:

- **Default action.** `default_action` accepts only `allow` or `deny`
  (`reject` is `InvalidDefaultAction`). Under v2, `deny` also closes inbound
  *forwarded* traffic, including Docker-published ports (ADR-0007 4.1 and
  4.5); output is accepted unless a rule says otherwise. This is why v2 is a
  new schema version: the same text would silently change an existing v1
  policy.
- **No `[services]`.** The deprecated service syntax is an
  `UnsupportedSchema` error; write explicit `[[rules]]`.
- **Selectors and positions.** See the [selector table](#selectors). `any` is
  written bare (`source = "any"`); every other selector keeps its prefix, and a
  bare word other than `any` is `InvalidSelector`.
- **Host ids.** `host:self` (any address of this host),
  `host:local-address:<ip>` (one observed local address), and, as a
  destination only, `host:published` (host ports, whoever serves them) are the
  only host ids v2 resolves. A `local-address` must be a unicast IPv4 or IPv6 address (not
unspecified, multicast, or the limited broadcast `255.255.255.255`; the
planner applies the same test to a v2 planner input) and is
  stored in canonical form (`2001:DB8::1` becomes `2001:db8::1`); anything
  else is `InvalidSelector`. Other host ids are structurally valid, but the
  planner blocks them as unresolved. v1 keeps its behaviour: any host id is
  accepted and planned as before.
- **`docker:` source.** Only `action = "allow"`: a `deny` or `reject` is
  `InvalidAction`, because a new container address would escape it
  (ADR-0007 4.6). `docker:*` is any container of this host, matched by the
  bridge it arrives from instead of its address.
- **CIDR families.** An `icmp` rule refuses an IPv6 CIDR and an `icmpv6` rule
  an IPv4 CIDR in the destination too, and a rule whose source and
  destination CIDRs are different families is `InvalidCidr`.
- **Overlap analysis.** `any` contains every CIDR, so it overlaps (and can
  cover) a `cidr:` selector; overlaps with symbolic selectors stay
  `UnknownOverlap`.

### NAT entries

`[[nat]]` declares a destination or source translation (ADR-0007 4.7). NAT is
**IPv4-only** in this release.

| Field | Required | Values |
| --- | --- | --- |
| `id` | yes | rule-id syntax; shares one namespace with `[[rules]]` ids (`DuplicateRuleId`), and `legacy.` stays reserved |
| `chain` | yes | `dstnat` or `srcnat` |
| `action` | yes | `dstnat`: `dnat` or `redirect`; `srcnat`: `snat` or `masquerade` |
| `source` | yes | `zone:`, `cidr:`, or `any` |
| `destination` | yes | `dstnat`: `host:`, `cidr:`, or `any`; `srcnat`: `zone:`, `cidr:`, or `any` |
| `protocol` | `dstnat`: yes (`tcp` or `udp`); `srcnat`: optional (`tcp`, `udp`, or `icmp`) | absent on a `srcnat` entry means every protocol, and then `ports` and `port_scope` are refused |
| `ports` / `port_scope` | as for rules; a `dstnat` entry must list `ports` (`port_scope = "any"` is refused) | single ports and ranges |
| `to_address` | `dnat` and `snat`: yes; `redirect` and `masquerade`: refused | one unicast IPv4 address, not loopback (use `redirect`), unspecified, multicast, or broadcast |
| `to_port` | `dnat` and `redirect`: optional; `snat` and `masquerade`: refused | one port, or a range whose length equals a single `ports` range, mapped one to one |
| `priority` | yes | `u32`; lowest first within its chain |

A `dstnat` destination cannot be a `zone:` because prerouting has no output
interface yet, and a `srcnat` destination cannot be a `host:` because locally
delivered traffic never reaches postrouting. IPv6 is refused wherever it
appears (`InvalidNat`): an IPv6 `cidr:`, `host:local-address:`, or
`to_address`, a referenced zone listing an IPv6 subnet, or `icmpv6`. Other
NAT errors are `InvalidNat`, `MissingField`, `InvalidSelectorPosition`, and
the shared port, protocol and id codes.

Within one chain, two entries with the same match, priority and effective
translation are `DuplicateRule` (a `dnat` without `to_port` and one mapping
`8000-8010` to `"8000-8010"` are duplicates); a proven same-priority overlap whose translations differ
on some port both entries match is `Conflict`. Translations are compared as
the effective mapping of each port of the overlap, not as written: `8000-8010`
to `to_port = "9000-9010"` and `8005-8015` to the same `to_port` conflict
(8005 becomes 9005 in one and 9000 in the other), while `8005-8015` to
`"9005-9015"` agrees with the first on its whole overlap; an overlap that depends on symbolic selectors is
an `UnknownOverlap` warning. Normalized NAT entries sort by chain (`dstnat`
first), priority, source, destination, protocol, ports, action, translation,
and id. Whether a target is a Docker container address, collisions with
foreign translations, and forwarding sysctls are planner checks (#65 stage
4; see [NAT](#nat-adr-0007-47-65-stage-4)).

### Planning v2 policies

The planner receives the normalized policy as JSON, so it judges the shapes
themselves whatever version the input declares.

**Shapes of later stages.** Until the #65 stage that implements a shape, the
plan is blocked with a typed `BlockReason::NotYetSupported { stage, detail }`
whose detail says "not yet supported (#65 stage N)", and the rule is not
planned. The same shape guard runs when a transaction is built, whether from
the planner or from a plan taken as given, and when a transaction plan is
validated for execution: an operation with one of these selector shapes never
becomes a transaction, whatever its plan claims. Since #65 stage 5
(`docker:` sources) no selector shape is blocked by stage; the typed reason
and the guard remain for a later stage that needs them, and every remaining
refusal is a shape rule of its own (below).

`[[nat]]` entries are planned since stage 4 (a v1 input carrying one, which
validation never produces, is refused as needing schema version 2).

A stage-2 or stage-3 shape (an `any` source, a `zone:` or `cidr:`
destination, a `host:` source, an `any` destination) under a v1 label is
refused as needing schema version 2: v1 has no chain layout for it. A hand-built v2 `reject` default (validation never produces one) is
blocked as an invalid default with no default operation, and so is any
default under a policy version other than 1 or 2. A v2 host id other than
`host:self` or `host:local-address:<ip>` (as a source or a destination) is
blocked as an unresolved `BlockReason::Unknown`. Transaction conversion and
execution validation also refuse a schema v2 operation in a plan without the
v2 chain layout (no `ConnectionState` operation), a `zone:`/`cidr:`
destination operation that carries no destination networks (on OUTPUT a
destination zone may name output interfaces only), and an operation of
another shape than OUTPUT's: a `host:` source off OUTPUT, an OUTPUT
operation without one, an `any` destination without one, a `host:` source
to a `host:` destination, every OUTPUT rule to a `docker:` destination
(refused in stage 3), and an OUTPUT rule matching an ingress interface, a
publication, or a container target.

**Chain derivation (ADR-0007 4.4, stage 2).** The policy never names chains:

| Source \ destination | `host:` | `docker:` | `cidr:` / `zone:` |
| --- | --- | --- | --- |
| `zone:`, `cidr:`, `any` | INPUT, as v1 | FORWARD on each DNAT'd publication; a drop also on INPUT for the identity's host-network containers (an allow to those is refused) | FORWARD, matched by the destination's networks of the family and (zone) its interfaces as output interfaces; plus INPUT, matched by the destination networks, unless they provably cannot be delivered to this host |
| `host:` (stage 3) | refused (local to local) | refused in stage 3 (see [OUTPUT](#output-adr-0007-44-45-48-65-stage-3)) | OUTPUT; an `any` destination too |
| `zone:`, `cidr:`, `any`, `docker:*` to `host:published` (allow only) | INPUT, and FORWARD for DNAT'd connections (`docker:*`: INPUT only); see [published ports](#published-ports-and-docker-lifecycle-hostpublished-docker) | | |
| `docker:*` to `host:self` (allow only) | INPUT, from Docker bridges by name form | | |
| `docker:` (stage 5, allow only) | INPUT | refused (container-to-container, out of scope) | FORWARD (container egress), plus INPUT unless the destination provably cannot be delivered to this host; see [`docker:` sources](#docker-sources-adr-0007-46-65-stage-5) |

- **Families.** A rule matches the families its protocol (ICMP is IPv4,
  ICMPv6 IPv6, TCP and UDP both) and its source share. A source that names
  subnets (a `cidr:`, a zone with subnets) has only their families; one
  without subnets (an interface-only zone, `any`) has no subnet constraint
  and spans both. A rule whose protocol and source subnets share no family
  (ICMPv6 from a zone of IPv4 subnets) is refused; it is never planned
  without a source match. This applies to schema v1 too, as a documented
  safety exception to "v1 keeps its refusals and output exactly" (owner
  decision 2026-12-04): the earlier v1 operation matched only the zone's
  interface for IPv6 and so admitted every IPv6 source on it, more than the
  policy names. Its refusal reads `rule <id>: protocol icmpv6 (IPv6) and the
  subnets of its source share no address family, so it matches nothing;
  add a source subnet of that family or remove the rule`.
- `any` as a source matches every source of both families (no source
  match).
- **A local translation before FORWARD.** A v2 deny or reject to a
  `cidr:`/`zone:` destination is refused, by the planner and by Apply, while
  a foreign translation before FORWARD that its traffic may reach could
  deliver that traffic to a local socket instead: a `redirect`, a `dnat` to
  one of this host's addresses or local routes (or to an unknown target), an
  unknown statement such as `NETMAP`; native, iptables-nft, and legacy rules
  alike. One provably disjoint from the denied traffic (another port or
  destination network, a local destination type) is admitted
  (`docs/specs/nftables-by-default.md`, decision 13). A rewrite before
  FORWARD (a destination address or port set, a non-local `dnat`) is
  followed: every later chain is analysed with the rewritten field widened,
  so a redirect of the rewritten traffic is still refused.
- **Named limit (pre-existing): INPUT denies, the INPUT deny default, and a
  foreign redirect.** An INPUT deny (v1, or v2 to a `cidr:` destination this
  host delivers locally) and the deny default are decided on INPUT, after
  PREROUTING; a foreign `redirect` (or `dnat` to a local address) changes what
  they match. Denied traffic may so reach another port's listener, and a
  redirect to an allowed port keeps the original port reachable from the
  sources that port is allowed from. ManyFW does not refuse for this (only
  FORWARD and OUTPUT denies are analysed for bypasses); it warns when a readable
  translation reaches an INPUT allow. Resolve such a translation in its owning
  tool.
- **INPUT for `cidr:`/`zone:` destinations.** The rule is also planned on
  INPUT unless no destination network of the family overlaps what this host
  delivers locally: its addresses, the prefixes of `local`, `broadcast`,
  `anycast`, `multicast`, and unclassified routes in any table, multicast
  (`224.0.0.0/4`, `ff00::/8`), and the IPv4 limited broadcast. Local delivery
  is known only from complete host addresses and routes that include the
  local table; unknown delivery plans INPUT. Apply repeats the derivation
  on live routes and refuses, as a stale plan, a FORWARD operation whose
  destination the live routes may deliver here without the INPUT operation
  for the same rule, family, and destination; `forward-check` reports it as
  drift.
- **A TCP allow from a bridge zone to this host** (owner decision,
  2026-12-30). A TCP INPUT allow from a `zone:` that lists interfaces and
  subnets, each interface an exact name (not `lo`) observed as a `bridge`,
  `tun`, or `wireguard` link with no master, is not analysed on the locally
  generated path (OUTPUT, POSTROUTING, and the looped-back PREROUTING and
  INPUT): that traffic arrives on `lo`. So Docker's `nat OUTPUT` translation
  and the masquerades do not refuse it. PREROUTING and INPUT are analysed for
  the interfaces as before. UDP, `cidr:`, a zone without subnets, and an
  unproven link keep the full analysis. It admits every host on the zone's
  interfaces and subnets, every container of a Docker network included.
- **Published services.** A FORWARD rule to a published Docker service
  matches the conntrack original publication (`ct status dnat`, `ct
  original` host address when named, `ct original proto-dst`). A FORWARD
  *allow* also matches the translated destination (the observed container
  addresses, `ip`/`ip6 daddr`, and the container port, `tcp`/`udp dport`)
  and the container's bridge as output interface, so it admits only
  connections translated to its own container: of two services on one
  bridge, it admits one. The bridge must resolve from Docker's networks and
  correlate with its link (below); an allow whose bridge does not is
  refused. A publication that names no host address is verified only
  through a DNAT that translates local destinations only: the rule carries
  `fib daddr type local`, or every control-flow transfer to its chain is a
  plain `jump` preceded only by matches and counters and either guarded by
  `fib daddr type local` or made from a chain that is itself reached only
  that way (recursively); a `goto`, a verdict map (anonymous or named), or
  an unguarded path through an intermediate chain leaves it unproven. In
  iptables mode every transfer to `DOCKER` must be a `-j DOCKER` from
  `PREROUTING` or `OUTPUT` with `-m addrtype --dst-type LOCAL`, as Docker
  emits, and the nftables listing must show the same guard on the same
  jump. Without that proof the mapping is not verified and the allow is
  refused, by Apply's final check and by `forward-check` alike. Docker's
  DNAT excludes the target network's bridge as ingress (`! -i docker0`); for
  an allow, the verifier admits that exclusion when the bridge is the
  allow's own (verified by name and ifindex) and another interface still
  reaches the publication, and the allow excludes the same interface
  (`meta iifname != <bridge>`), so `docker run -p 8080:80` is allowable in
  both Docker modes. Docker's IPv6 DNAT also skips link-local sources
  (`! -s fe80::/10`, `ip6 saddr != fe80::/10`). For `host:published` and
  `docker:*` that one exclusion is verified: such a source is not translated,
  reaches INPUT at the host port, and the INPUT half of the rule decides. A
  `docker:` allow or drop has no INPUT half, so its IPv6 DNAT is verified only
  when its source subnets exclude `fe80::/10` (`any` and a zone of interfaces
  only do not). Any other source exclusion must be disjoint from the source
  subnets. An allow whose source interfaces are all excluded is
  refused, and a live DNAT excluding other interfaces than the reviewed
  allow is drift (`docs/specs/nftables-by-default.md`, decision 14). A
  FORWARD drop passes no bridge: a wildcard publication stays unverified for
  it, as before. A FORWARD *drop* never names the bridge or the target, so a
  recreated, readdressed, or re-networked container cannot escape it.
  **Documented limit (owner decision, 2026-12-30; follow-up planned):** an
  *allow* is pinned to the observed container addresses. After a redeploy or
  reboot that changes one, the port is closed to the allowed sources until a
  new plan and Apply; `status` and `forward-check` report the drift, and
  docker-sync does not repair it.
  For a container on several networks, Docker translates a publication to one
  of its addresses: exactly one must have a verified DNAT, with no other
  translation of that protocol and port, and it is the only target. Otherwise
  the refusal is `dnat unverified: ...` and names why.
- **Host-network containers.** A container in the host network namespace
  (mode `host`, or a `container:` chain that reaches such a container)
  listens on this host's own addresses; an allow to it would be a host-wide
  INPUT allow of those ports with no evidence of which listeners are the
  container's. It is refused: name `host:self` (with the ports) for an
  intentionally host-wide rule. A drop to such a container is planned on
  INPUT (schema v1 plans none, so it refuses a `docker:` rule of either
  action naming one). Such a container publishes nothing through Docker, so
  it does not make Docker's publications incomplete for any other rule or
  for a deny default (owner decision, 2026-12-30): that holds only when no
  container in the host's namespace has a publication endpoint or an address,
  and every container's namespace can be told. Every other gap still refuses,
  beside it too. A `docker:` rule is refused when a container of its identity
  has a namespace that cannot be told (an unread mode, or a `container:`
  chain that is unresolved, cycles, or disagrees with `/proc`). Replicas not
  exited, created, or dead count, paused and restarting ones included. The
  plan names these containers in a notice: their ports are this host's
  ports, governed by `host:self` INPUT rules and by the default where no
  rule matches. Which ports they listen on is not observed or claimed.
  A `docker:` drop on INPUT depends on live Docker like a FORWARD one: Apply
  and the dry run refuse changed containers, and `forward-check` (and
  `status`) report `drifted` when a replica moved into the host's namespace
  without an INPUT drop, or a service with one now publishes a port that no
  drop covers.
- ADR-0007 4.3: a destination zone that lists only interfaces names every
  address, this host's own among them, and INPUT cannot match an output
  interface; the rule is refused (name `host:` instead, or add subnets).
- A source and destination with no address family in common are refused.
- FORWARD `reject` is unsupported (use `deny`).

**Chain layout and connection state (ADR-0007 4.5, stage 2).** A v2 plan
carries a typed `ConnectionState` operation per chain scope (path and
family); its presence selects the v2 layout of `inet manyfw`, both chains
`policy accept` base chains at priority -300, in RouterOS order:

- input: `ct state established,related accept`, `ct state invalid drop`,
  `iifname "lo" accept`, the ICMPv6 neighbour-discovery accept and the DHCPv6
  client accept (`ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept`,
  owner decision 2026-12-09, `chains-v12`; both with an IPv6 input scope), the
  rules in priority order (first match wins), then the family-scoped default;
- forward (when the plan has a FORWARD rule or default):
  `ct state established,related accept`, `ct state invalid drop`, the rules
  in priority order, then, with a deny default, per family the ingress
  exemption (`meta nfproto <family> iifname { lo, <container bridges> }
  accept`) and the family-scoped default drop.

**Both families, always (owner decision, 2026-12-09; schema v1 and v2).** With
`default_action = "deny"` the INPUT default is planned for IPv4 **and** IPv6
whatever the families of the policy's INPUT rules, as the FORWARD default of a
v2 deny always was: an IPv4-only policy closes IPv6 INPUT. Each family gets
what its default needs (v2: the connection state with established/related,
invalid and loopback, and the ICMPv6 neighbour-discovery and DHCPv6 client accepts for IPv6; v1:
the default's own exceptions, now including the same DHCPv6 client accept); the emitted rules change only by the added
IPv6 default operations and that DHCPv6 accept, which is new ingress for v1 too. A family the host cannot enforce (`ipv6` capability
unsupported or unknown, or a limitation of the IPv6 observation) is refused
like a rule of that family would be, never silently skipped. An allow default
plans none of this. The same plan carries the warning
`IPv6 INPUT is closed by the deny default; add an IPv6 rule for SSH if you reach this host over IPv6`
(`plan.input_warnings`, absent without one; `plan --observe` prints it to
stderr, Apply and `apply --dry-run` repeat it in their `warnings`) when it
holds the IPv6 INPUT deny default and no IPv6 INPUT allow while the host has an
IPv6 address that is not loopback or link-local (or its addresses are not
observed completely). A bundle planned by an earlier build for an IPv4-only
deny policy holds no IPv6 default, so it is no longer the plan of its input
and Apply refuses it as stale: re-plan it.

These generated operations need the capabilities their matches use, as
explicit rules do: connection state requires `conntrack`, and the input
loopback exception and the forward exemption require `interface_matching`.

**Forward default and its exemption.** Under a v2 deny default the FORWARD
default closes inbound forwarded traffic, Docker-published ports included
unless an allow names them. It is planned only when Docker's networks were
observed completely and every bridge-driver network's bridge both resolves
(`com.docker.network.bridge.name`, else `docker0` for the default network,
else `br-` and the first 12 characters of the network id; `host`, `null`,
`overlay`, `macvlan`, and `ipvlan` have none) and correlates with its link in
this network namespace: exactly one link of that name, of kind `bridge`
(rtnetlink `IFLA_INFO_KIND`), holding each of the network's IPAM gateways
with that subnet's prefix length. A network that reports no gateway, an
unresolved bridge, or a missing, non-bridge, or non-correlating link blocks
the forward default. With the networks observed, the exemption admits `lo`,
`docker0` and every custom bridge name Docker lists, and every link whose name
matches one of `br-0*` to `br-f*`, each of the bridge forms only for links of
kind `bridge` (`meta iifkind bridge`), and binds no link index, so a network created,
removed, or recreated later is covered (owner decision, 2026-12-30). That
form is wider than the names Docker writes (`br-` and 12 hex digits): any
bridge named `br-` and one lowercase hexadecimal digit matches (`br-ex`,
`br-cam`). Planning refuses a link of that form that is neither a Docker
network's bridge nor named `br-` and 12 hex digits, and any admitted link
that carries a main-table default route; `forward-check` reports either as
drift. A link of that exact name is trusted (only root creates one). Only a
host where Docker is unavailable and no interface looks like a Docker bridge
(`docker0`, `br-` and 12 hex digits) exempts `lo` alone. The exemption
follows the rules
(ADR-0007 4.5 interpretation): a rule can still restrict container traffic
routed off its bridge, and the default never applies to it. Traffic between
containers on one bridge crosses the IP hooks only with bridge netfilter on
(`br_netfilter`, which Docker in native nftables mode does not load), and
otherwise never reaches ManyFW's chains. ManyFW does not rely on either:
whatever a rule or the exemption does to same-bridge traffic where bridge
netfilter presents it is incidental, never protection, and
container-to-container traffic is out of scope. A v2 allow default
plans no FORWARD default. Established connections survive a new deny until
they close; ManyFW never flushes conntrack.

The plan lists every observed Docker publication a v2 deny default closes
(`forward_default_closures`: identity, family, protocol, host address and
port, container port, the allow rules that reopen it for their sources, and
its `coverage`; absent without a FORWARD default), by the effective
first-match FORWARD rules: a rule covers a publication when it is a
`host:published` rule whose ports admit its host port (never a publication on
loopback), a `docker:` rule for it, or a `cidr:`/`zone:` rule whose networks hold its
translated container address, whose ports admit its container port, and
whose output interfaces (if any) include its bridge, address and bridge
taken from the same network attachment (a container on several networks
is evaluated per attachment, and an allow covering only some of them is
`uncertain`). Rules are taken in the order the layout emits them
(priority, then rule id), so of two rules of equal priority the one whose
id sorts first matches first. `closed` means no allow covers it: it is
closed to forwarded traffic, except from the exempted container bridges
(containers of other Docker networks, and hairpin connections from its own
bridge when Docker translates them, as with `userland-proxy: false`) and
traffic from this host, which crosses OUTPUT, never FORWARD; it is never
closed to every source. `reopened` lists the allows no covering deny
precedes (closed to other forwarded traffic, with the same exceptions);
`uncertain` (with the reason) means a covering deny precedes an allow, or an
allow may not match it (an interface pattern, an unresolved bridge). Apply and `apply --dry-run` recompute the list on
live Docker and refuse a plan whose list differs, for example a publication
added after planning on an unchanged bridge. Apply also binds the reviewed
list into the transaction (a `manyfw-forward-default-closures:`
precondition), and the backend compares it with its own final Docker
observation during admission, immediately before the first change, so a
publication added after Apply's first check is refused too. Apply prints
the list in its warning and in its JSON output (`forward_default_closures`).

**Ordering of foreign chains.** A schema v2 plan whose foreign ruleset is
fully read (structured, nothing unanalysable, and no unreadable statement:
an unreadable expression list or expression, an unknown statement kind, an
uncorrelated xtables target, an unreadable verdict map or match; a read
predicate the analysis takes both ways does not count) is not refused
because several foreign base chains share a hook, nor for iptables-save's
missing priority metadata: its conflict analysis places every base chain by
hook and priority (chains of the same or an unknown priority in either
order), and Apply repeats that analysis on the live listing. The plan's
explanations name each such hook. Apply also refuses a v2 plan whose rule
operations are not in the planner's order (priority, then rule id), the
order the layout emits and the closure list assumes; and when an allow's
DNAT is not verified, the refusal says why. Every other plan keeps these gates,
deny-only plans included, and so does a v2 plan with an allow default and
explicit Docker drops: the historical carve-out of a verified drop-only
plan from these gates is schema v1's alone. Apply repeats the completeness test on the
live listing: a v2 plan meets a live ruleset that is not fully read with a
hook holding more than one base chain (ManyFW's own included) and is
refused.

**Apply and verification.** The v1 layout and every v1 refusal are
unchanged for plans without connection state. Live verification,
interrupted-recovery verification, the checkpoint and restore grammar, and
the owned-table ownership check accept the v2 layout (and only with its
forward invalid drop present may a forward chain hold accepts, exemptions,
or defaults). A checkpoint carrying any v2 rule must hold the emitted order
whole: input established/related, invalid, loopback, at most one ICMPv6
accept (then, with it, at most one DHCPv6 client accept; a table of an earlier
build has none and is restored as it was), the rules, then one default per family; forward established/related,
invalid, the rules, the exemptions, then the defaults, with exactly one
exemption and one default for each family with a FORWARD default. A deny
default is one layout: while any input default survives, the forward chain
must hold the exemption and default of both families (a checkpoint without
the whole forward tail, or without one family's pair, is refused), and the
typed admission of a v2 plan requires the same (an allow default plans
neither). Apply and `apply --dry-run`:

- revalidate the exempted bridges on live Docker and live links: the same
  correlation, the same names and ifindexes (a bridge deleted and recreated
  under its name is refused); a plan that exempted only `lo` needs Docker
  still unavailable and no live link that looks like a Docker bridge;
- revalidate the live network attachment `(network, address)` of every v2
  allow's targets and the bridge of that live network (a container that
  kept its address on another network has moved);
- verify the live DNAT of every Docker FORWARD rule, allows included, and
  locate the verified rules in the listing the conflict analysis reads: only
  those occurrences are the expected rewrite, at their base chain's
  priority (`docs/specs/nftables-by-default.md`, decision 9). Each check
  reads one consistent capture: the nftables listing, the legacy state, and
  the iptables-nft frontend dumps, each read once and replayed for every
  consumer (a failed read replays as that failure, never as an empty
  state: a denied legacy table-name read leaves the legacy state unknown).
  A host proven to have no iptables at all (neither save command starts, no
  distribution directory holds a frontend, no legacy table is active, and the
  listing holds no xtables expression) has no rule in a nat dump: an empty
  one, so Docker's native nftables mode needs no iptables. Every other failure
  to read a dump stops `plan --observe`, `apply`, `forward-check`, and the
  boot restore alike, as does a host where only one of the two save commands
  is missing;
  the listing is read again last and must be unchanged (counters aside).
  The nat dump every consumer reads is the `*nat` section of the one
  `iptables-save -c` read of each family; it is read again at the end of
  the capture and its nat section must be unchanged, counters aside (an
  in-place `iptables -R` can keep the nft rule and its handle while changing
  options the listing shows only as an opaque `xt` expression). For an iptables-nft frontend it
  must describe the listing's nat table rule by rule: the same chains (an
  empty, accepting built-in chain that iptables-nft never created may
  appear in the dump only), the same rules in the same order, and in each
  the same predicates (addresses, interfaces, protocol, ports, the
  address-type guard, connection state, the packet mark, comments,
  extensions and targets, each as the listing shows it: native, or an `xt`
  match or target by name; a native `meta mark` match must have the dump's
  `-m mark` value, mask and negation). Otherwise Apply refuses and
  `forward-check` reports `unknown`. The
  search for other translations of a published port reads it by verdict: a
  translation to the publication's own container target and port by another
  manager is the same service and does not refuse a drop (v1 and v2, as
  before stage 2), while a v2 allow admits only Docker's located DNAT;
- compare Docker's networks with the planned observation only when the
  plan's operations consume them (a v2 exemption, or an allow naming a
  bridge): a network created between planning and Apply never refuses a v1
  publication drop.

`forward-check` verifies the same bindings on a confirmed plan (exempted
links, allow bridges and targets, the INPUT derivation on live routes, the
publications, the container ingress form, and the targets and conflicts of
`host:published` ports; not yet a NAT entry's live target delivery and forwarding,
which Apply checks, and which `status` reports under `conflicts`) and reports `drifted`, or `unknown` when one cannot be read;
it never reports `in_sync` for one it did not check. Owned tables in this
layout are a new recovery semantics (`publication-v1+fence-v1+chains-v13`;
`chains-v12` was the build before `host:published`, `docker:*`, and the
bridge-name exemption, `chains-v2` was the stage-2 build before its audit, `chains-v3` the build
before a v2 allow could exclude its DNAT's ingress bridge, `chains-v4` the
build before the output chain (#65 stage 3), `chains-v5` the build
before the nat chains (#65 stage 4), `chains-v6` the stage-4 build
before its audit, and `chains-v7` the build before the `docker:` source
sets (#65 stage 5), whose records this build does not recover
automatically);
upgrades stay quiescent.

### Published ports and Docker lifecycle (`host:published`, `docker:*`)

**Principle (owner requirement, 2026-12-30).** With a policy that states
intent by zone, no ordinary Docker lifecycle event needs a policy edit, a
plan, an Apply, or a confirm, and none makes `status`, `forward-check`, or the
boot restore report drift, a conflict, or a refusal: a new container, a new
service on a new published port, a redeploy or rename, a new container
address, a network created, removed, or recreated, a Docker restart, a
reboot. Only a change that breaks or widens the policy is reported.

`forward-check`, `status`, `apply`, and `apply --dry-run` read Docker, the
links, and the firewall one after another, so a redeploy between those reads
can look like a change: a check that does not pass is read once more, whole,
and the second result is the one reported. `docker pause` changes nothing: a
paused container still serves its published ports.

A drop or reject that another manager adds to traffic a `host:published` rule
allows (a fail2ban ban in `DOCKER-USER`) only refuses more. As the boot
restore does, `forward-check` names it and reports no drift; `status`
`conflicts` reports it and the next Apply refuses it, as for any allow. A
policy with `[[nat]]` has no such exception.

```toml
[[rules]]
id = "tailnet-published"
source = "zone:tailnet"
destination = "host:published"
protocol = "tcp"
port_scope = "any"
action = "allow"
priority = 20

[[rules]]
id = "containers-ssh"
source = "docker:*"
destination = "host:self"
protocol = "tcp"
ports = [22]
action = "allow"
priority = 30
```

**`host:published`** admits the source to HOST ports, whoever serves them: a
container behind Docker's DNAT, docker-proxy, or a host program (when no
container publishes the port, or for a connection Docker does not translate).
It is an allow of `tcp` or `udp`, in a destination only, with exact ports,
ranges, or `port_scope = "any"` (every port; `ports` and `[[nat]]` refuse it).
Sources are `zone:`, `cidr:`, `any`, or `docker:*`; `docker:<id>` and `host:`
are refused, and so is an interface pattern. A zone with subnets covers only
their families.

**A deny before a published allow.** A published port is reached through
FORWARD, where only the container's address and port are seen. So a deny of
the same protocol and ports with equal or earlier priority does not stop it
when it names this host:

- to `host:self` or `host:local-address:`, it is refused unless the two
  sources provably cannot overlap;
- to a `cidr:` or a `zone:` with subnets, `check` warns, and planning refuses
  it unless the sources cannot overlap or the destination holds no
  non-loopback address of this host (unknown addresses may be any).

Give the allow the higher precedence, narrow the deny, or deny the container
(`destination = "docker:<id>"`). An address this host gains later inside such
a destination is drift in `forward-check`. A rule's destination is required,
and `any` is not one, so no deny names every destination.

**Sources open to the internet** (owner decision, 2026-12-30). A source is
public when it is `any`; a `cidr:`, or a zone with subnets only, that holds an
address outside private space; or a zone whose interface has a main-table
default route (below; another table, such as a Tailscale exit node's, does not
count) or whose uplink cannot be told because the routes are not completely
observed, unless its subnets are all private. A zone of another interface is
private, whatever its subnets. Private space is RFC 1918, `100.64.0.0/10`,
`169.254.0.0/16`, `127.0.0.0/8`, `fc00::/7`, `fe80::/10`, and `::1`;
documentation and other special ranges count as public.

A **default route**, here and for the container-bridge checks above, is a
unicast route of the main table that is a `/0` or is shorter than `/8` (IPv4)
or `/16` (IPv6), as a VPN's `0.0.0.0/1` and `128.0.0.0/1` or a provider's
`2000::/3` are, unless it lies wholly in private space. Routes of other tables
(policy routing) are not counted: an uplink reached only through them is not
detected.

```toml
[[rules]]
id = "public-web"
source = "any"
destination = "host:published"
protocol = "tcp"
ports = [80, 443]
action = "allow"
priority = 10
```

A public source takes **individually listed ports only**: `port_scope = "any"`
and ranges (`"80-81"`; adjacent listed ports are not a range) are refused. The
plan and Apply warn, naming the ports: they are "reachable from the internet,
whoever serves them now or later". The accepted risk: a container that later
publishes one of them, or a host program that listens on it, is public. A
public `cidr:` or zone can also be spoofed on any uplink it does not exclude.
A source that names no narrower address (`any`, `/0`, or a public zone of
interfaces alone) does not admit IPv4 sources in `100.64.0.0/10`, which
Tailscale drops on every interface but its own; a `zone:` or `cidr:` rule
admits them where intended. A `host:self` allow of the same port is still
covered by it: the plan warns, naming the ports, that those sources do not
reach a published container, and neither refuses nor reports drift for them. An interface that gains a default route after the
Apply, on a rule with more than listed ports, is refused by `apply` and is
drift in `forward-check`.

Per family it emits, without a port match for `port_scope = "any"`:

- INPUT: `<source> fib daddr type local <family> daddr != <loopback>
  <protocol> dport {N} accept`;
- FORWARD: `<source> ct original <family> daddr != <loopback> ct status dnat
  ct original proto-dst {N} meta l4proto <protocol> accept`.

`any` emits no interface and no source match; each half is still limited to
the listed ports and never matches a loopback destination. The INPUT half
matches only this host's addresses. The FORWARD half matches the connection's
original destination and port but cannot tell that the destination was this
host's: the kernel would admit another manager's DNAT of a published port,
also one translating traffic in transit or to a LAN host. Docker's own DNAT
applies to local destinations only, and any other is refused or drift as
follows.

The kernel matches no target: a translation of a published port to anything
but a running container publishing it is refused by `plan --observe`,
`apply`, and `apply --dry-run`, and is drift in `forward-check` when added
later (a translation by a manager other than Docker is also a conflict). A
publication on loopback only (`-p 127.0.0.1:…`) stays closed. A port no
container publishes yet is not refused; the plan says it is prepared, not
proved. `port_scope = "any"` keeps the INPUT half, so it also admits every
host program listening on a port, loopback excluded, from that source.

A `host:self` allow of a port Docker publishes is refused, because Docker
translates the connection away from the host, unless ONE `host:published`
allow covers the same family, protocol, port, and all of its sources with no
FORWARD deny ahead of it. So `host:self` over `1-65535` beside
`host:published` over any port plans, whatever Docker publishes. For a
`host:published` allow, and one whose interfaces are all exact names other
than `lo`, loopback destinations are not analysed: an INPUT accept admits nothing new to them,
and translated traffic is analysed on FORWARD. Neither is a
`host:published` allow followed on the looped-back path, which the input
baseline's `lo` accept decides first. On FORWARD, a `host:published` allow
that names no input interface is followed from outside the container bridges:
what arrives from one is accepted by the ingress exemption, so what Docker
drops there (an internal network's way out, isolation between networks) is not
a conflict of the published allow.

**`docker:*`** is any container of this host, as a source, to `host:self` or
`host:published` (container SSH, a host database, a published service
reached through the host's address). It is an allow of `tcp` or `udp` with
exact ports, ranges, or `port_scope = "any"`, on INPUT only, matched by the
bridge the packet arrives from: `docker0`, the custom bridge names Docker
lists, and links matching `br-0*` to `br-f*`, all of kind `bridge` (see the
forward default above, including what else that form matches and when it is
refused or drift). It never matches a loopback destination. Over every port
(`port_scope = "any"` or `1-65535`) the plan and Apply warn that every
container, one added later included, reaches every program listening on the
host's non-loopback addresses. On IPv4 it excludes `100.64.0.0/10`, because
Tailscale drops those sources on any interface but its own; a container
network inside that range is not admitted. A packet a container spoofs is
admitted like any other from its bridge. It needs no `docker-sync` and has no
timed sets.

`explain`, `audit`, `status`, `forward-check`, and the plan summary name
what serves each published port now; that is information, never a decision.

**What still needs a re-apply** after a Docker change:

- an allow or deny to `docker:<id>` (pinned to the container's address and
  bridge) when that container moves; use `host:published` for published
  services;
- a `docker:<id>` source: a recreated network (see
  [`docker:` sources](#docker-sources-adr-0007-46-65-stage-5)); and, with a
  FORWARD allow from it, any new network, because that allow excludes the
  bridges observed at planning;
- a new custom bridge name (`com.docker.network.bridge.name`) that does not
  start `br-` and a hexadecimal digit (drift says so);
- Docker installed, or first observable, after the Apply (a plan made without
  Docker exempts `lo` alone);
- a rule naming a container subnet, a bridge, or an address (`cidr:`,
  `zone:`, `[[nat]]` targets) when those change;
- a new published port that no `host:published` rule's ports include;
- an upgrade from a build before `chains-v13`: plan, Apply, and confirm once
  (until then the boot restore refuses the old record). Before a downgrade,
  remove `host:published` and `docker:*` rules and Apply.

A public service needs no re-apply either: a public source over its listed
ports, as `public-web` above.

### OUTPUT (ADR-0007 4.4, 4.5, 4.8; #65 stage 3)

A schema v2 rule with a `host:` source is locally generated traffic and is
planned on OUTPUT only, one operation per family its protocol, its source,
and its destination share (`ConnectionState` with `path: output`; owned
resources `manyfw-output-v4`/`-v6`):

- **Source.** `host:self` matches every source (no source match);
  `host:local-address:<ip>` matches exactly that address (`ip`/`ip6
  saddr`), which must be an observed local address of the host snapshot.
- **Destination.** `any` matches every address (no destination match);
  `cidr:` its network; a `zone:` its networks of the family and its
  interfaces as output interfaces (`oifname`), ANDed, or its output
  interfaces alone when it lists no subnets (ADR-0007 4.3; only INPUT
  refuses such a zone). A `host:` destination is local to local and refused
  (validation refuses it, and so does the planner for a hand-built input),
  as is an `any` destination without a `host:` source.
- **`docker:` destination.** Refused in stage 3, whatever the action
  (owner decision, #65 stage-3 audit): `rule <id>: an OUTPUT <Action> to
  docker:<name> is refused: it would match the containers' current
  addresses, which a recreated container does not keep and another container
  on the same network may reuse, and a confirmed exception would not be
  revoked when that happens; for an intentional network-wide output rule,
  use a cidr: destination naming the Docker network's subnet instead`.
  Matching by address fails open on recreation and same-bridge address
  reuse, and containers on several networks would be matched as the cross
  product of their addresses and bridges; a deny would also miss their
  publications, which this host reaches through `lo`. Typed admission, the
  transaction shape guard, and the rule emitter refuse such an operation
  whatever produced the plan, so no OUTPUT plan binds live Docker state.
- **Hook.** OUTPUT has no capability field: its evidence is the observed
  hook itself, a base chain of an `ip`, `ip6`, or `inet` table on it with
  its priority (a `bridge`, `arp`, or `netdev` chain on the output hook is
  not; a host without any is
  blocked, `MissingHook { hook: Output }`, as for FORWARD). The admission
  of a new Apply (and its dry run) rechecks it on the live listing it binds:
  a plan with OUTPUT rules is refused when no `ip`, `ip6`, or `inet` base
  chain on the output hook is listed, and, separately, when those listed
  have no readable priority (ManyFW's own counts, with the owned table
  present). Recovery, rollback, the changed-boot restore, and the
  recognition of an already restored checkpoint never run that check: after
  a reboot no foreign chain may have recreated the hook, and restoring a
  valid checkpoint must not depend on it.
  Connection state needs `conntrack` and the loopback accept
  `interface_matching`.

The owned `output` chain is a `policy accept` filter base chain at priority
**-180** (after conntrack at -200, so `ct state` works; before mangle at -150
and dstnat at -100, so it sees the destination the process addressed):
`ct state established,related accept`, `oifname "lo" accept`, then the
OUTPUT rules in the planner's order (priority, then rule id; first match).
It has **no default rule**: output is accepted unless a rule says
otherwise, and `default_action` governs inbound and forwarded traffic only
(a plan never carries an OUTPUT `SetManagedDefault`; under an allow default
the families of OUTPUT rules still get their INPUT default, as FORWARD
rules do). Every destination this host delivers to itself leaves through
`lo` and is never decided by an OUTPUT rule. OUTPUT `reject` is allowed (the
local socket gets the ICMP error). The rules match the destination the
process addressed: a translation after the chain changes where a packet
goes, not what the rule matched. A new deny applies to new connections;
established connections survive until they close, and ManyFW never flushes
conntrack. The plan says so in its explanations.

**Conflict analysis** (`docs/specs/nftables-by-default.md`, decisions
15-18): an OUTPUT allow is analysed on the output path (OUTPUT, then
POSTROUTING, and unplaced hooks first), decided by ManyFW's chain at -180.
A `host:self` allow, emitted without a source match, is analysed for every
source (`::` during duplicate address detection included); a
`host:local-address:` allow for its address. A foreign drop anywhere on
that path refuses it, as do a destination translation of its traffic, any
rewrite before -180, and any route-changing write of its traffic on OUTPUT
(a source, destination, or mark change, any other identified non-address
field, a source translation): the kernel looks the route up again, and a
policy route may then be `local` (the packet would leave through `lo`, then
cross PREROUTING and INPUT); no route evidence rules that out. A write on
POSTROUTING reroutes nothing; there a source, destination, or mark change
only widens the output interface for later chains.

An OUTPUT deny needs foreign rules whose statements were observed: one
planned from a flat projection is blocked for insufficient evidence (so is
a FORWARD deny). It is analysed for packets in every conntrack state (the
owner's conntrack scope restricts allows only) and refused when something
that may run before ManyFW's chain (OUTPUT at priority -180 or lower,
-180 itself, an unknown priority, an unplaced hook) may change the
destination its traffic addressed: a destination translation or rewrite
(any target), an unknown statement (`queue`, a `mangle` of a field the
analysis does not identify, such as a raw payload offset), or an
unresolvable transfer; for a `host:local-address:` deny, a source rewrite
or translation of its traffic too. A deny that names output interfaces (a
`zone:` destination with interfaces) is refused by any route-changing write
its traffic may reach before or at -180, walked from every output
interface (that ManyFW's chain then matches the rerouted interface is not
established), and by any such write, translation, or unknown statement
after it whose result may be its traffic: the later pass walks every
connection of its protocol and source, to any destination, port, and
destination type (a local-type-guarded DNAT of a connection to this host,
Docker's nat OUTPUT, reroutes it off `lo` onto a bridge). A chain at -180
or of unknown priority or hook is evaluated in both orders. Chains after
-180 change nothing a deny without interfaces matched.

**Warnings (ADR-0007 4.8).** An explicit OUTPUT deny or reject is reported,
never refused, when its own match covers (an earlier allow is not
subtracted):

- DNS: TCP/UDP 53 to the nameservers of `/etc/resolv.conf`, or to any
  address when the stub resolver is local (a nameserver on loopback or on
  one of the host's addresses, or a resolv.conf that lists none, whose
  resolver library then uses 127.0.0.1) or the nameservers are unknown (the
  file unreadable, or not observed);
- NTP: UDP 123, any address;
- HTTP/HTTPS package and registry pulls: TCP 80 or 443, any address;
- IPv6 neighbour discovery: an ICMPv6 deny or reject to `any`, a zone of
  interfaces only, or a network overlapping `ff02::/16` or `fe80::/10`
  (service `neighbour_discovery`): ManyFW's output chain has no
  neighbour-discovery exception (INPUT's does not cover OUTPUT), so the
  host may lose IPv6 on the link. A deny of ICMPv6 to an on-link global
  prefix also stops unicast neighbour-unreachability probes to neighbours
  there and is not warned about.

The host snapshot records `/etc/resolv.conf` read-only
(`resolvers`: `Nameservers([...])`, an IPv6 zone index dropped, or
`Unreadable(reason)`; absent from older snapshots, which read as not
observed, and omitted when not observed so their JSON is unchanged).
`plan` lists the warnings in the plan (`output_warnings`: rule id, service
`dns`/`ntp`/`package_pulls`, families, detail; absent without one). Apply
and `apply --dry-run` recompute them from the **live** `/etc/resolv.conf`
before any change, print each in `warnings` with a note (OUTPUT denies apply
to new connections; traffic to this host through `lo` is never denied; the
recovery path needs no network: the deadline rolls back locally), and list
them typed in `output_warnings` (absent without one). Apply writes those
lines (`warning: ...`) and the typed list (one JSON line,
`{"output_warnings":[...]}`) to stderr and flushes it before the
transaction starts, so the operator has them even when the submission then
fails; a write failure refuses Apply before any change. The success report
repeats them. A plan without an OUTPUT deny or reject reads no resolv.conf
at Apply or in the dry run. When one rule's IPv4 and IPv6 operations cut a
service for different reasons (different nameservers), the warning's
`detail` keeps each family's (`IPv4: ...; IPv6: ...`).

**Apply and verification.** The apply batch creates the output chain only
for a plan with an OUTPUT rule. Live verification, interrupted-recovery
verification, the checkpoint and restore grammar, and the owned-table
ownership check accept it only in the v2 layout (with the input invalid
drop) and only as emitted: the chain at -180 on the output hook,
established/related, loopback, then at least one rule and nothing else (no
default; no ingress interface, `ct status`, or `ct original` match in an
OUTPUT rule). A rule's listed expressions must be the emitted ones, or
exactly those without a leading `meta nfproto` match that a later `ip`/`ip6`
header match of the same family implies: nft lists an inet rule such as
`meta nfproto ipv4 ip daddr 198.51.100.0/24 udp dport 53 drop` without it
(KVM run 47845070654 refused its own table before this was accepted); this
holds for every owned rule, v1 included. Typed admission refuses an OUTPUT
operation in another resource, an OUTPUT scope without its connection state
(or connection state without an OUTPUT rule), and an OUTPUT default. The live chain-ordering
check counts ManyFW's own output chain on the OUTPUT hook. Owned tables
with an output chain are recovery semantics `chains-v5` (`chains-v7` since
#65 stage 4 and its audit, `chains-v8` since stage 5, `chains-v9` since its KVM fix, `chains-v10` since the audit's element timeout, `chains-v11` since the owner decision that makes every source a pair of sets, `chains-v12` since the DHCPv6 client accept of the IPv6 INPUT baseline, `chains-v13` since `host:published` and the bridge-name exemption).

### NAT (ADR-0007 4.7; #65 stage 4)

A schema v2 `[[nat]]` entry (validated as in [NAT entries](#nat-entries);
IPv4 only) is planned as a typed `EnsureTranslation` in ManyFW's own nat
chains of `inet manyfw`, and each `dnat` or `redirect` also as the
`EnsureTranslationAccept` it derives:

- **Chains.** `dstnat`: a `policy accept` nat base chain on prerouting at
  priority **-110**; `srcnat`: on postrouting at **90**. Both run before
  Docker's (-100 and 100), and the kernel keeps a connection's first NAT
  mapping, so ManyFW's translation does what it says (KVM scenario
  `v2_nat_first_mapping_wins`). A chain exists only with an entry of it.
  Entries are emitted in NAT priority order, then by id (first match).
- **Matches.** `meta nfproto ipv4`, then the source (`cidr:` its network,
  `zone:` its subnets as `ip saddr` and its exact interfaces as `iifname`;
  a zone naming an interface pattern is refused), the destination
  (`host:self`: `fib daddr type local`; `host:local-address:<ip>`: that
  observed address; `cidr:` its network; a srcnat `zone:` its subnets and
  its interfaces as `oifname`; `any`: none), the protocol and ports, then
  the translation: `dnat ip to <address>[:<port>]`, `redirect [to :<port>]`,
  `snat ip to <address>`, `masquerade`. A `to_port` range shifted from its
  `ports` range is emitted one rule per port (at most 1024 ports; more is
  refused); the identity mapping keeps the port.
- **Derived accept.** It admits exactly the connections the entry
  translated: its sources and input interfaces, the original destination
  (`ct original ip daddr`: the entry's network or address, and for
  `host:self` this host's IPv4 addresses observed at planning), the
  translated destination (`ip daddr`: a dnat's target, a redirect's
  delivery, which is this host's planned IPv4 addresses), `ct status dnat`,
  and the original and translated ports (`ct original proto-dst`, then the
  transport `dport`), bound pair by pair: one rule per port of a shifted
  range, a kept port or range with itself, every original port to one
  target port; never their cross product (#65 stage-4 audit, H2 and L3). An
  `any` entry names no original destination (it matches every one). The
  planned addresses are every observed IPv4 interface address but
  loopback, unspecified, multicast, and the limited broadcast; an entry that
  names them is refused unless the addresses are observed completely. A
  redirect's is on INPUT, a dnat's on INPUT
  when this host delivers its target locally and on FORWARD otherwise
  (unknown local delivery is refused). It follows the explicit rules of its
  chain and precedes the FORWARD exemptions and the defaults, so an
  explicit deny of the translated traffic still wins and a deny default does
  not close it. Its scope gets the chain's connection state (FORWARD
  included); under an allow default the INPUT default of IPv4 is planned as
  for FORWARD and OUTPUT rules.
- **Only translated connections.** `ct status dnat` is set only when the
  translation changes the connection's address or port (Linux
  `nf_nat_setup_info`). A redirect or `dnat` that keeps the port of a
  connection already addressed to its target (for a redirect, the input
  interface's primary IPv4 address) changes nothing, so the derived accept does
  not match it: the explicit rules and the default decide. Under an IPv4 INPUT
  deny default the plan warns (`nat_warnings`), whether or not an explicit
  allow covers the port; the emitted rules are the same. A connection whose
  destination address a translation changes is delivered to that address, where
  nothing may listen: the lockout check never counts it as accepted, and
  refuses a management connection over it. It does the same for a redirect
  when it cannot tell the input interface, since the kernel drops a redirected
  packet whose input interface has no IPv4 address. Read from the kernel
  source; not yet evidenced on a real kernel.
- **Refusals.** A dstnat to a Docker container address (an observed
  container address, a published endpoint's or any network attachment's,
  or one in a Docker network's subnets; with Docker's
  networks not observed completely only a host where Docker is unavailable
  and no interface looks like a Docker bridge is free of them): `publish the
  container with Docker instead`. A dnat to a target this host does not
  deliver while `net.ipv4.ip_forward` is not `1`: the host snapshot records
  `net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding` read-only
  (`forwarding`, omitted when not observed, so older snapshots are
  unchanged); ManyFW never changes sysctls. A dstnat of a port an observed
  Docker endpoint publishes, whatever its mechanism (a userland-proxy one
  without any DNAT rule included); Docker must be observed completely,
  unless it is unavailable and no interface looks like a Docker bridge
  (#65 stage-4 audit, M2 and L1). For this rule alone (planner and Apply),
  an observation that is partial only because some containers have no
  ManyFW or Compose identity counts as complete: its only diagnostics and
  limitations are `IdentityUnresolved` and its networks are observed
  completely. The rule reads publications, container addresses, and
  networks, never identities, and an unidentified container's are read and
  checked like any other's (a failure to read them is a diagnostic of its
  own); every other gap (an inspection failure, a malformed container, a
  temporal inconsistency, another limitation, networks not observed
  completely) still refuses (decided 2026-12-07 by the coordinator under
  the owner's delegation, after KVM run 47880361782). The owner extended
  the exception on 2026-12-09 (#65 stage 6) to every consumer that never
  reads identities, and the planner's plan-wide gate on a published endpoint
  without identity now applies only to a policy with a `docker:` source (see
  ADR-0007). An entry whose hook (prerouting for dstnat,
  postrouting for srcnat) has no observed `ip`/`ip6`/`inet` base chain with
  a priority (`MissingHook`/`MissingPriority`), as for OUTPUT.
- **Conflict analysis** (`docs/specs/nftables-by-default.md`, decisions
  19-22): ManyFW's nat chains join the analysed ruleset exactly as written,
  so its translations are exact rewrite events: an own dstnat that
  translates an own allow's traffic refuses (`allow rule <id> ... ManyFW NAT
  entry <id> ...: change the policy`), and so do two own dstnat entries
  whose matches overlap. A derived accept is analysed like an allow whose
  one expected rewrite is its own entry: chains before -110 see the original
  tuple, the rest the translated one; a foreign drop of either refuses it
  (Docker's iptables `FORWARD` drop policy refuses a forwarded one until
  that traffic is accepted in `DOCKER-USER`). A dstnat entry collides with
  any readable foreign destination translation that may match its protocol
  and port, in any chain or hook, whatever addresses either names; a srcnat
  entry with any foreign source translation whose match may overlap its
  own; an unknown statement, a transfer to an unobserved chain, an
  unreadable listing, or a flat projection counts as a collision
  (`own_translation_collision`). A foreign nat base chain on prerouting at
  a priority at or below -110 refuses a plan with a dstnat entry, one on
  postrouting at or below 90 a plan with a srcnat entry, even without a
  colliding rule: a lower priority takes the connection's first NAT
  mapping, an equal one runs in an unspecified order; a chain of unknown
  type or priority there counts (owner decision, #65 stage-4 audit, M1). A
  dstnat entry whose original match (sources, input interfaces,
  destination, protocol, ports) may overlap an own INPUT deny or reject, or
  an own FORWARD deny of a destination network the entry diverts, refuses
  the plan: the translation would run before that deny decides
  (`own_translation_bypass`: `deny rule <id> (<path>) may be bypassed by
  ManyFW NAT entry <id>`; owner decision, #65 stage-4 audit, H1). A deny of
  the translated traffic precedes the derived accept and wins; a FORWARD
  drop of a Docker publication matches the conntrack original, which an own
  translation keeps.
- **Warnings.** A srcnat entry whose match covers connections this host
  originates (it names no input interface, and its source is `any` or holds
  one of this host's IPv4 addresses, every address when they are not
  observed completely) also rewrites their source, management and outbound
  connections included: the plan carries a typed warning (`nat_warnings`,
  absent without one), which Apply and `apply --dry-run` repeat in their
  `warnings`, never a refusal (#65 stage-4 audit, L4).

**Apply.** The batch adds the nat chains with the layout's other chains and
their rules after the filter rules. A new Apply (and its dry run) rechecks
on live state: the nat hooks (an `ip`/`ip6`/`inet` base chain with a
readable priority on prerouting or postrouting), the collisions (the live
analysis, the early foreign nat chains included), for a plan with a dnat,
where the live routes deliver each target (a plan whose derived accept is
on the other chain is stale) and IPv4 forwarding for a forwarded one, and
for every plan with a dstnat entry the planner's Docker rule on live Docker
and live links, and the planned local IPv4 addresses a derived accept names
against the live address dump (a change makes the plan stale). Recovery
never runs these checks. Apply and `apply --dry-run` list the translations
and derived accepts (`translations`, absent without a NAT entry), and warn
that a rollback (or a later Apply) removes ManyFW's translations for new
connections only: connections already translated keep their conntrack
mapping until they end (ManyFW never flushes conntrack). Live and interrupted verification, the checkpoint and restore
grammar, and the ownership check accept the nat chains only in the v2
layout and only as emitted: each chain at its hook and priority with at
least one `manyfw-nat-v1-` rule of its own direction (a dnat or redirect in
dstnat, with a destination port; an snat or masquerade in srcnat), IPv4
matches in rank order, no other match or statement; each derived accept
(`manyfw-nat-accept-v1-`) in input or forward after the rules and before
the exemptions and defaults, with its translated destination (`ip daddr`),
`ct status dnat`, its original and translated ports, and accept. The
ownership check of a live or listed table reads every NAT rule's and
derived accept's shape and digest by that grammar. A listing may omit the leading `meta nfproto
ipv4` where a later match or statement implies it (an `ip` header match,
`ct original ip daddr`, `dnat ip to`, `snat ip to`). Typed admission binds
each translation to its chain's resource and refuses NAT operations out of
the planner's order. Owned tables with nat chains are recovery semantics
`publication-v1+fence-v1+chains-v7` (`chains-v6` was the stage-4 build
before its audit, fc21b42; `chains-v11` since #65 stage 5, its KVM fix, its audits, and the pair decision, `chains-v12` since the DHCPv6 accept); `chains-v7`,
`chains-v6`, and `chains-v5` (eeacc74) records are not this build's to
recover automatically.

Limits: NAT of locally generated traffic (output dstnat) is out of scope; a
foreign translation added after Apply on a ManyFW NAT port is shadowed by
ManyFW and reported only by a later plan; overlapping own dstnat entries are
refused; foreign redirects keep the pre-existing named limit for INPUT
denies (own ones are refused, above); a kept port range's accept still
pairs the range with itself (an original port to another port of the same
range is admitted only for a translation that made it, which the collision
refusal leaves to ManyFW's own).

### `docker:` sources (ADR-0007 4.6; #65 stage 5)

A schema v2 rule whose source is a `docker:` identity is accepted only with
`action = "allow"` (validation; the planner refuses a hand-built deny or
reject too: a new container address would escape it) and never with a
`docker:` destination (container-to-container traffic is out of scope) or
an `any` one. It is planned from the Docker observation:

- **Planned networks.** Every running container of the identity, none in
  the host network namespace (it has no bridge; name `host:self` as the
  source instead), each with at least one network address; every network it
  is attached to must be observed exactly once with a host bridge
  correlated with its link (the forward exemption's rule, applied to that
  network: a link of that name and kind `bridge` holding the network's
  gateways with their prefixes), and every address must lie in that
  network's subnets. No running container, an unbridged network (macvlan,
  ipvlan, overlay), an uncorrelated bridge, or a partial network
  observation refuses the rule. Docker must be observed completely, as for
  a `docker:` destination, and an unidentified container with a published
  endpoint keeps blocking the plan (a `docker:` source is matched by
  identity; ADR-0007, decision of 2026-12-09). The Docker
  observation records every container's network attachments (`addresses`:
  network and address, published or not; omitted when empty, so older
  snapshots are unchanged).
- **Owned sets.** For each family the planned networks have subnets of, one
  owned set in `inet manyfw`: `docker_src_` followed by the first 16 hex
  digits of the SHA-256 of the identity, the family, and the planned
  networks (name, bridge name and ifindex, subnets of the family), then
  `_v4` or `_v6`; `type ipv4_addr` or `ipv6_addr`, no flags. A re-plan
  against another network, bridge, or subnet names another set. The
  operation (`EnsureRule`) carries it (`source_set`: name, identity,
  family, networks; omitted from every other operation, so their JSON is
  unchanged).
- **Paths.** To a `host:` destination, INPUT; to a `cidr:`/`zone:`
  destination, FORWARD, plus INPUT unless the destination provably cannot
  be delivered to this host (the stage-2 rule for every such destination,
  which Apply rechecks on live routes). Only the families the planned
  networks have are planned.
- **Match.** `ip`/`ip6 saddr` the planned subnets, then `saddr
  @docker_src_…`, then `iifname` the planned bridges, then the destination
  (on FORWARD, `oifname != { every Docker bridge the planner observed }`
  next: container egress only; the operation carries the names as
  `excluded_destination_interfaces`, omitted from every other operation),
  protocol, and ports, accept. The subnets and bridges bound whatever the
  set holds; the conflict analysis reads them as the source, a sound
  superset of every element (`docs/specs/nftables-by-default.md`, decision
  23 for its local-origin path), and the output-interface exclusion as the
  allow's output interfaces, so Docker's isolation drops of traffic to a
  bridge (KVM run 47891106193) are not conflicts while a drop on the uplink,
  the container's bridge as input, or the destination still is. A
  destination zone that names a Docker bridge as output interface (or a
  pattern that may match one) refuses the rule: container-to-container
  traffic is out of scope.

Apply declares each set empty after the chains and before the rules (`add
set`), and lists the sets with their identities and networks
(`docker_source_sets` in Apply's and `apply --dry-run`'s output, absent
without a `docker:` source) with a warning that the allowed containers are
admitted only once docker-sync has filled the sets. A new Apply (and its dry
run, and the submission's last revalidation) rechecks every planned network
on live Docker and live links (same network, same bridge name and ifindex,
same subnets), also for a plan without FORWARD rules; a change is a stale
plan. Typed admission, the transaction shape guard, and the rule emitter
refuse a `docker:` source without its planned set, with a set whose name is
not the digest of its definition, with other subnets or bridges than its
set's, on OUTPUT, or other than allow, and any other source carrying a set.

**Elements are volatile.** The sets' declarations are owned state; their
elements are not. One canonical form, shared by the owned-state binding,
the checkpoint, rollback's comparisons, live and interrupted verification,
and the ruleset fingerprints, removes the elements of `inet manyfw`'s
`docker_src_*` sets (and only those; the fingerprints and the capture's
consistency check also ignore every timed element's countdown, and what counters
and quotas have counted: a counter's `packets` and `bytes`, a quota's `used`,
never a quota's limit). A checkpoint therefore never holds
elements, and restoring it declares the sets empty. The ownership check
accepts such a set only in the v2 layout and only as Apply declares it
(family, table, a pair's `_a` or `_b` name, type, `flags timeout`, the fixed
`timeout 30`, and its elements); the checkpoint grammar also requires every
declared set to be referenced and every reference declared, a set match only in
an INPUT or FORWARD accept and only with the planned subnets and bridges it
narrows, and the pair complete and symmetric: both sets declared, and each
accept that references one directly followed by its twin (identical but for the
other set, `_a` first, in the same chain under the same comment). The live
listing verification compares every chain in order, which enforces the same
adjacency, and docker-sync's validator holds the checkpoint's rule.

**`manyfw docker-sync --watch`** (a service: `packaging/systemd/manyfw-docker-sync.service`,
`packaging/openrc/manyfw-docker-sync`; installed by `manyfw enable`, #68)
requires root in the same
environment gate as Apply and a working nft; it is the only mode (`--watch`
is required, and there is no `--flush`). It subscribes to Docker's container
and network events on the local socket, looks at the sets at once, then on
every event and at least every 5 seconds after the previous observation
began. Each step observes Docker and the links, then under the transaction
lock (retrying after 1 second while a transaction or its nft batch holds it)
reads the verified owned table, finds a transaction of this build's recovery
semantics whose plan the table verifies against (elements aside), and
computes the addresses each pair should cover: those, on the planned
networks, of the identity's running containers that lie in the planned
subnets of the pair's family; others are not admitted and are logged.
**It only ever creates.** The one command it submits is `create element`
(libnftables-json `{"create": {"element": ...}}`: an add with `NLM_F_EXCL`;
`create` is valid for any `ADD_OBJECT`, an `ELEMENT` included, in
libnftables-json(5) as shipped with nft 1.0.6 and later), with an explicit
timeout, in an owned `docker_src_*` set of the verified table (a guard refuses
any other command, table, set, element shape, or timeout: no `add`, no
`delete`, no `flush`, no `replace`, no `insert`, no other object). The reason
for `create` over a plain `add`: an `add` of an element a timed set already
holds does nothing before Linux 6.12 but **updates its expiry from 6.12**
(nf_tables commit 4201f3938914, earlier or later), so on 6.12 and later it
could shorten a foreign element in a replacement set; a `create` of one fails
with `EEXIST` on every kernel (the kernel returns the error when
`NLM_F_EXCL` is set and the element exists, whatever the expiry) and the
batch, being atomic, applies nothing. Doubt does not empty anything: when Docker is unreachable or its event stream breaks (it
reconnects after 5 seconds), a planned network is removed or recreated, its
bridge is replaced or gone, its subnets changed, a bridge appeared that the
plan's frozen exclusion lacks, a namespace is shared, an observation has a
gap, the links or the transaction records cannot be read, or no plan of this
build matches the live table, docker-sync simply stops renewing the
addresses concerned, and they expire on their own at most 30 seconds after
the last observation that justified them. An instance Docker reports with an
`IdentityConflict` or `DuplicateLogicalIdentity` diagnostic is not admitted
(one that names no instance admits nobody). Elements are created only after an
observation; a container that takes an address freed by another before the
freed address's last lease ends (up to 30 seconds after the last observation
that justified it) is admitted (ADR-0007 residual risk).

**Every owned source is a PAIR of sets** (`chains-v11`, owner decision
2026-12-09): `docker_src_<16 hex>_v4_a` and `_v4_b` (`_v6_a`/`_v6_b` for an
IPv6 source), both declared `type ipv4_addr|ipv6_addr`, `flags timeout`,
`timeout 30`; the plan names the pair by its base (`docker_src_<16 hex>_v4`,
the digest of identity, family, and networks). Every docker-source accept is
emitted twice, identical but for the set reference (`ip saddr @…_a`, then
`ip saddr @…_b`, adjacent, under one comment), so an address in either set
is admitted. Renewal alternates between the sets, because a refresh by
delete-and-create would need a delete, and re-adding a present element is not
a refresh on every kernel (see above). For each desired address docker-sync
looks at the listing: held by neither set, it is created in `_a`; held by
exactly one set with at most 12 seconds left (or no expiry listed), created in
the other; held by both, nothing. It never creates in a set whose listing holds
the address, so a batch fails `EEXIST` only when the table changed since the
listing, in which case it is listed again and tried once more in the same step
(never turned into an `add`, never a delete; nft's own error is not captured,
so any refused batch is treated alike), and a second refusal fails the step,
retried a second later. **An element that expired but is not yet collected is
no obstacle**: the kernel's hash backend, the only one with timeouts and no
interval flag, treats an expired element as absent when it looks for the key to
insert (`nft_rhash_cmp` rejects it: `nft_set_elem_expired` on 5.15 and 6.1,
`__nft_set_elem_expired` with the transaction timestamp on 6.8 and 6.12), and
`nft` does not list it, so neither the listing nor the create sees a conflict
(sources read for 5.15, 6.1, 6.8, and 6.12).

**The exact condition for a healthy watcher never leaving a gap.** The
constants are fixed in `manyfw-core`: element timeout 30 s, the oldest
admitted observation `MAX_OBSERVATION_AGE` 5 s (nothing at all is created from
an older one: a Docker whose collection, the listing, and the record scan add
up to more than that admits nobody, which fails closed), the renewal threshold
`T` 12 s, the step period 5 s. The shortest lease is `L = 30 - 5 = 25` s. An
address created in one set at `t0` for `L` seconds is handed to the other set
by the first listing in `[t0 + L - T, t0 + L)`, a window `T` wide; the first
set is created again by the first listing in `[t0 + L, t1 + L')` where `t1` is
the hand-over, a window at least `L - T` wide. Both are at least 12 s wide, so
**a healthy watcher leaves no instant at which a running container is held by
neither set while the interval between the listings of the owned table of two
consecutive admitted steps is at most `T - 1 = 11` seconds** (12 s less the
whole-second rounding of the listed expiry; the commit latency of the create,
milliseconds, is not modelled). The condition is on the interval between
LISTINGS, not between step starts: a long start gap followed by a slow
collection stretches it (steps 11 s apart with collections alternating between
0.2 s and 4.7 s put listings up to 15.5 s apart), while a constant collection
time keeps listings exactly as far apart as the starts. Whatever lengthens the
interval is availability only: lock contention (retried after a second), a
failed step (retried after a second, doubling for each further failure up to
10 s), the reconnect backoff (5 s), a wedged Docker. The condition is proved
by simulation with a fake clock over a grid of constant and alternating
collection times (0.2 s to 4.7 s) and step-start gaps, asserting that every
configuration whose measured longest listing interval is within 11 s has no
hole; beyond it holes appear (at 15 s between listings in the worst phase, and
for a single late listing about 20 s). A late step costs availability for the
allowed container until the next step re-creates the address, never an
exposure.

**docker-sync's own Docker collection.** So that the 5 s age bound is
reachable on a busy host, docker-sync does not use the planner's and Apply's
discovery: it asks Docker for no firewall mode (no `version`, no `/info`: the
set logic does not use it), lists only the containers that can hold an address
(a status filter at Docker for running, paused and restarting, and the same
filter again on the summary's state; a summary naming no state is inspected),
and inspects them concurrently, 8 at a time, each call within 2 s and the whole
within 3 s (60% of the age bound): the budget covers the container listing, the
inspections and the network listing (which gets what is left of it, at most 2 s,
and is a timeout, so a gap, when nothing is left); the link dumps are local
netlink reads outside it. Each worker thread has its own connection and runtime,
dropped when its work is done. Namespace identities are read for each running or
paused container as described above. An inspection that fails, times out, or
is not started in time is an inspection failure: an evidence gap that withholds
(nothing is admitted or renewed from that observation, and `forward-check` is
`unknown`), never read as the container's absence. A container listed as
exited is not observed, so one that restarts within the step is admitted by the
next step from a fresh observation, never from stale data, and one listed as
running that stopped before its inspection is projected from that current
inspection. Every step logs how long the collection took, with a warning above
3 s. The planner's and Apply's discovery (every container, the firewall mode)
is unchanged.

**A refused batch and a foreign element.** When nft refuses a batch, its first
line of stderr (bounded to 300 characters, control characters removed) is
logged, the step lists again once, and a second refusal fails the step; after
repeated failures the retry waits 1, 2, 4, 8, then 10 seconds instead of
collecting Docker every second. An element of an owned set with more than the
30-second timeout left cannot have been created by docker-sync: it can only be
a foreign write into the set, so docker-sync refuses the step (nothing is
submitted, the element is untouched) and `forward-check` reports `drifted`.
Residual: a writer with root can put such an element there, and docker-sync then
stops renewing (fail closed: nothing is admitted or renewed from that table
until the element expires, however long that is); this is availability, and
docker-sync still never deletes or shortens it.

**Element lifetime is kernel-enforced and observation-anchored** (audit): every
element is created as `{"elem":{"val":<address>,"timeout":N}}`. N is the lease:
30 seconds less the age of the Docker observation the address came from,
counted from when that observation began (the collection and any wait for the
transaction lock included) and rounded up to whole seconds, so a lease never
outlives its observation by more than the fixed 30 seconds. docker-sync creates
nothing from an observation older than 5 seconds, and it reads the
observation's age as late as userspace can: immediately before it builds the
batch and hands it to `nft`, after the listing, the ownership validator, and
the transaction-record scan (not when the lock was taken), so a slow step after
the lock counts against the lease and an empty pair is not filled from an
observation that went stale meanwhile. The instant the kernel commits the
batch after `nft` has it is not bounded by userspace; the whole-second rounding
up of the age is the only slack against it. Whatever happens to docker-sync, a
stop signal, a kill, a crash, the transaction lock, or an upgrade, the kernel
expires what nobody renews: **a stale element admits until at most 30 seconds
after the last Docker observation that justified it**, not 30 seconds after the
last submission, and no process, hook, or lock is needed to expire it. The
declarations are owned state (the ownership check, the plan verification, the
checkpoint grammar with its symmetric-pair rule, the restore, the nft probe,
and the KVM batch validator require them), their elements and their expiry are
not (nft lists them as `{"elem":{"val":...,"timeout":...,"expires":...}}`, read
like a plain address, and every canonical form, including the firewall capture
consistency check, drops them).

**docker-sync never deletes anything, on any path** (owner decision,
2026-12-09, replacing every earlier flush design): there is no flush on a stop
signal (SIGTERM and SIGINT just return), on a reconnect, on repeated failure,
or on drift; no systemd `ExecStopPost=` and no OpenRC `stop_post`; no
`docker-sync --flush`. The elements already added expire by themselves, so a
stopped, killed, or failed service leaves nothing admitted for longer than
the lease, and nothing docker-sync does can remove or shorten an element of a
table that turns out not to be ManyFW's. A failed step is retried after 1
second and logged; it counts toward nothing. **One reference validator guards
every write** (the ordinary step too), run on a fresh listing under the lock:
the `inet manyfw` table carries the ownership marker; each `docker_src_*`
set has the owned declaration (a pair's `_a` or `_b`, `flags timeout`, the
fixed timeout) and is declared once; every pair is complete (both sets
declared); every rule that mentions a set is a ManyFW `manyfw-rule-v1`
INPUT/FORWARD accept that mentions exactly one owned set, once, as a positive
same-family source-address lookup (`ip saddr @set`, `ip6 saddr @set` for a v6
set; never negated, never another field or header, never nested), at least one
rule doing so for each set; and the pair is symmetric: every such rule has
exactly one twin, identical but for the other set of the pair (same chain,
comment, and expression, interface-name set members compared sorted). Anything
else (a drop that uses a set, a negated lookup, a foreign marker, an untimed
set, a lone `_a`, a missing or altered twin, a `chains-v10` single set) is
refused with the reason and zero submissions: the watcher logs the refusal and
tries again on its next step. `--watch` needs root, a working nft, and a
trusted recovery store (created and secured by it) before anything else: a
failed gate creates and takes no lock and submits nothing. All of it writes
only timed `create element`, under the transaction lock.

**Residual: the listing-to-commit interval.** The validation is of a listing;
an nft batch cannot be bound to the table that was listed (libnftables-json
addresses an element by family, table, and set name; handles are input only
for `delete` of the table or set itself; the kernel's `NFNL_BATCH_GENID` check
is computed by the nft process from its own cache, after the listing; the
table `owner`/`persist` flags tie a table to one long-lived netlink socket,
which short-lived `nft` subprocesses are not). A foreign manager that
replaces `inet manyfw` in that interval (milliseconds, under ManyFW's lock,
not the foreign manager's) can leave a same-named set of the replacement
receiving timed `create element`s of addresses ManyFW had decided to admit,
**but only if the replacement set holds none of the batch's addresses**: a
`create` of an element the set already holds fails the whole batch with
`EEXIST`, so a replacement set that holds any address in the batch receives
nothing, and no element of it is updated, shortened, or extended, on any
kernel (a plain `add` would update it from Linux 6.12, which is why it is not
used). What can land lasts at most the element timeout (30 seconds, then the
kernel removes it). A replacement set without `flags timeout` rejects the
whole batch (a timed create into it is `EINVAL`, and the batch is atomic), so
nothing is created. No foreign element is ever deleted or shortened by
docker-sync: it has no delete, no flush, no `add`, and a `create` changes
nothing that exists.

**Evidence gap versus drift.** The shared revalidation of a plan's sources
distinguishes proven drift (a recreated network, a bridge outside an
exclusion, a zone naming a bridge, a proven shared namespace) from
insufficient evidence (a container Docker could not inspect, a sharer whose
target cannot be placed). Apply refuses both. `forward-check` reports drift
for the first and `unknown` for the second, whether the sets are empty or
filled; drift proven alongside a gap stays drift. An address counts in
`forward-check` if either set of its pair lists it.

**Firewall capture consistency.** Apply, recovery, `forward-check`, and the
other consumers read one capture of the firewall (the `nft -j list ruleset`
listing before and after the dumps) and refuse it when the ruleset changed
while it was captured. The elements of ManyFW's own `docker_src_*` sets in
`inet manyfw` are volatile by design (timed, counting down second by second,
and rewritten by docker-sync), so they are dropped from that comparison
(KVM run 48328154151: an Apply was refused right after docker-sync refilled a
set); everything else, including those sets' declarations, every rule, and
any other table's sets, is compared whole. An inconsistent capture is read
again up to three times and is never used; one that keeps changing is refused.
Apply and recovery hold the transaction lock while they capture, so the
watcher's writes cannot interleave; the watcher takes the lock without
waiting and holds it for one short step, `apply` retries a collision with a
step for at most 5 seconds (the lock is never held while it waits), and the
recovery worker's deadline-driven rollback polls the lock, so docker-sync
cannot starve either.

**Discovery format (not policy behaviour).** Docker discovery now serializes
three more things: each container's names (without the leading `/`; omitted
when a container has none, so a snapshot without them serializes as before),
each running or paused container's network namespace identity (`netns`: the
device and inode of its `/proc/<pid>/ns/net`, omitted when not collected) or
the reason it could not be identified (`netns_gap`), and each network's Docker
ID. They are observation fields: the discovery JSON a
build emits carries them and the input fingerprint of a freshly built bundle
binds them, so a bundle built before an upgrade is stale against live
discovery (re-plan, bind, and Apply), exactly as for any other observed field.
They change no emitted rule: for every v1 and v2 scenario the plan (operations,
explanations, diagnostics) is identical with them observed or not, the input
fingerprint aside
(`container_names_change_the_input_fingerprint_and_nothing_emitted`,
`network_ids_change_the_input_fingerprint_and_nothing_emitted`, the first also
with every container in one namespace and with namespace reasons). Only a
`docker:` source reads them: names to resolve `--network container:<name>`,
namespace identities to group sharers, IDs to bind a planned network to the one
Docker has. Also in discovery, v1 included: a container inspection that reports no
`State` or no (or an empty) `State.Status` is Malformed (the collection is
`Malformed`, the container is not observed), never completed from the container
listing's state or read as `unknown`: it fails closed.

**Upgrade handoff (any `docker-sync` build change).** Stop the running
watcher before installing the new binary (`systemctl stop
manyfw-docker-sync` / `rc-service manyfw-docker-sync stop`; nothing is
deleted, the elements expire on their own), install, then start it. As a
backstop the watcher checks on every loop that the executable it runs is
still the installed file (the `/proc/self/exe` link not ` (deleted)`, its
inode equal to the path's, as the recovery worker checks its own); when it is
not, it logs the reason and exits non-zero so the init system starts the
installed build. An old watcher therefore never keeps writing leases under
replaced semantics.

**Upgrade from `chains-v9` or `chains-v10`.** Records written by earlier
builds stay readable (the planned network's `id` is optional in storage;
required of every new plan and admission) and are fenced by the recovery
semantics: never recovered or synced by v11. A live `chains-v9` or
`chains-v10` table declares one set per source (and `chains-v9` without
`flags timeout`), which v11 refuses to write into (the step refuses, and Apply
refuses a table it cannot verify as owned): the handoff is that the operator
drains the old watcher (above), verifies the table is ManyFW's (the
`manyfw-owner-v1` marker; every `docker_src_*` set referenced only by ManyFW's
own accepts) before removing it (disable or roll back with the old build, or
delete `inet manyfw`; never a table that is not
provably ManyFW's), re-plans with the v11 build (the stored plan is fenced,
its records stay readable), and applies it, which declares the pairs.

**Drift the sets and the plan must notice.** A FORWARD allow keeps its traffic
off Docker's bridges in one of two forms, each checked in its own form: the
negative `oifname != { ... }` list of the Docker bridges observed at planning
(the full observed bridge inventory is compared with it, and a bridge it lacks
is stale), and a destination zone's positive exact `oifname == { ... }` (its
outputs must stay disjoint from the live Docker bridges). A set shared by
several allows has one bound per allow, and all must hold. This is checked at
Apply's final admission (a stale plan), at every docker-sync step (the
affected addresses are no longer renewed and expire), and by `forward-check`
(`drifted`), because Docker's own isolation drop of traffic to a new bridge is
not unconditional; the detection window is at most the 5-second step interval
plus the remaining lease (30 seconds at most), which bounds it besides. A
container Docker could not inspect (an inspection failure, a malformed
container, any collection error) leaves a container out of the namespace
graph, and it may share an admitted container's namespace: nothing is admitted
or renewed while the observation has such a gap, Apply's admission refuses,
and `forward-check` is `unknown`, never `in_sync` (it needs complete evidence
before it reports in sync; drift proven by the complete parts stays drift). A
container with `--network container:<id>` that shares an admitted identity's
network namespace (transitively) with a different or unresolved identity is
refused at planning, withheld by docker-sync (a sharer appearing after Apply
included), and `drifted` in `forward-check`; one that shares the namespace
of a container that is not observed is refused too. A `container:<target>`
resolves as Docker resolves a container reference: an exact container ID, else
an exact container name (Docker's names, collected at discovery, without the
leading `/`), else an ID prefix of at least four characters; never a service
label or replica key, which name no container. An ambiguous target joins the
sharer to every candidate, and a paused or restarting container (it keeps its
namespace) stays in the graph as an intermediate node. **Network namespaces
are grouped exactly, by the namespace itself**: Docker joins a `container:`
target through the target's process, so in web <- M (`container:web`) <- S
(`container:M`, another identity) S stays in web's namespace after M stops, is
renamed, or is removed, which no `HostConfig` name shows. For every running or
paused container that has a namespace of its own the Docker adapter reads the
device and inode of `/proc/<State.Pid>/ns/net` (as root, in the initial pid
namespace; in docker-sync's collection and in the planner's, Apply's and
`forward-check`'s discovery alike) and the observation carries it. Containers
with the same identity are sharers whatever their network modes say
(host-network containers excepted: the host namespace says nothing); a sharer
of another or an unestablished identity refuses the source at planning and
Apply and withholds the address in docker-sync, and is `drifted` in
`forward-check`. The pid Docker reports can be reused between its inspection
and the read, so the process must still be the container's: a whole component
of one of its cgroup paths is the container's full ID (`/docker/<id>`) or
`docker-<id>.scope` (a substring or a short ID does not match), and its start time (field 22 of `/proc/<pid>/stat`) is the
same before and after the namespace is read. A running or paused container
whose namespace cannot be identified (pid 0 or none reported, `/proc`
unreadable, a process that is not the container's, a changed start time) is an
evidence gap (nothing is admitted or renewed, Apply refuses, `forward-check` is
`unknown`); a restarting container holds no namespace now and is not read (its
sharers hold the namespace through their own processes and are read). The
network modes still add their edges (an older snapshot has only those), and
two things the namespace cannot settle are evidence gaps too: **a running,
paused, or restarting sharer whose `container:` target does not resolve to a
container that currently holds a namespace** (unlisted, stopped, renamed,
removed: docker-sync's filtered listing and the full discovery agree) while its
own namespace is unknown (a restarting one, waiting between runs with no
process, holds no namespace and sends nothing, so it raises no gap until it
runs again and is read; Docker will not start a container that joins a target
that is not running), and a sharer whose identified namespace differs from
its identified target's (Docker's claim and `/proc` disagree). Where both ends
are identified the grouping is exact, so such a finding is scoped: a sharer
whose own namespace is identified is placed by it whatever its claim says (in
web's namespace it is a proven sharer, elsewhere it concerns nothing of web's),
and a contradicted claim withholds only the identity's containers in the two
namespaces involved and those whose own is unknown. A container whose own
namespace cannot be identified, or a sharer whose own is unknown, withholds
every identity host-wide. In a gap the containers it concerns are withheld and
`forward-check` is `unknown`. An inspection that does not report the container's
state (no `State`, no `Status`) is malformed, an evidence gap like any
inspection that failed. Only the processes Docker reports are read: a
non-container process that joined a container's namespace (`nsenter`, `setns`)
needs root or `CAP_SYS_ADMIN` and is in the trusted base (SECURITY). The
reading needs a **root observation** (docker-sync holds `CAP_SYS_PTRACE` for it,
`packaging/systemd/manyfw-docker-sync.service`): a non-root `discover` or
`plan --observe` emits a `netns_gap` for every running container, and a
`docker:` source is neither applied nor admitted from it (planning reads proven
sharing only; Apply's admission refuses, docker-sync withholds, `forward-check`
is `unknown`).
A discovery whose transport lists no Docker networks is never `Complete`: it is
`Partial` with a diagnostic and the `NetworksNotObserved` limitation (the live
engine lists them in both collection modes). A container whose identity Docker reports as conflicting or
duplicated counts as another identity throughout its connected namespace,
whatever label selected it, so the whole namespace is withheld (an unaffected
replica elsewhere stays admitted). Docker's ID of each
planned network is bound into the plan (and the set's name): a network
recreated under the same name, subnets, bridge name, and link is refused by
Apply, stops the renewal, and is `drifted`.

**After a reboot** (#68) the planned bridge ifindex no longer applies. When the
kernel's boot ID differs from the one `confirm` recorded, docker-sync accepts a
planned network only if its ID, `bridge` driver, bridge name, full subnet set
(both families), single `bridge` link holding every reported gateway, and the
absence of any other holder or claimant all agree with the plan ([security
model](SECURITY.md#docker-source-bridges-after-a-reboot)). It records the new
ifindex in `<hex of the transaction ID>.correlation`, beside the record, before
admitting by it, and that index is then required for the rest of the boot (a
running docker-sync also holds it in memory, should the file disappear).
`forward-check` and `status` use the same rule without writing. A mismatch is
`drifted`; evidence that cannot be read is `unknown`; both withhold. Set names
and rules do not change.

`forward-check` on a confirmed plan with `docker:` sources reports
`drifted` when a planned network changed or a set holds an address Docker
does not justify (a stale admission), and `unknown` (never `in_sync`) while
a set lacks an address docker-sync would create now;
docker-sync's own health is `manyfw status`'s (#65 stage 8). The listing it
reads the elements from is verified against the confirmed plan itself
(declarations included), and a Docker observation that cannot tell a
container that is gone from one it failed to inspect (partial, unavailable)
is `unknown`, never `drifted`. Owned tables with these sets are recovery
semantics `publication-v1+fence-v1+chains-v13` (`chains-v12` before the published-port layout, `chains-v11` before the DHCPv6 accept); `chains-v10` (one set per
source, deleting refreshes), `chains-v9` (the sets
without `flags timeout`), `chains-v8` (1573ec9, 09db78d: the FORWARD accept
without its output-interface exclusion), and `chains-v7` records (1664ae5)
are not this build's to recover automatically.

### Migrating from v1

`manyfw check` on a v1 policy prints one non-blocking `Info Migration`
diagnostic pointing to schema v2. It is printed by `check` only and is not
part of the normalized report, so `plan --file` output and the JSON forms of
v1 policies are unchanged. To migrate: set `version = 2`, rewrite any
`[services]` as `[[rules]]`, replace `reject` defaults, name host
destinations `host:self` or `host:local-address:<ip>`, and review what a
`deny` default now closes.

## IDs and normalized ordering

Canonical rule IDs are required, unique, case-sensitive, lower-case, and at
most 128 characters. They match `[a-z0-9][a-z0-9._-]*`; the `legacy.` prefix is
reserved for generated IDs. IDs are logical identities, not content hashes;
changing ports, action, or priority does not require changing an ID.

Generated IDs use normalized, unambiguous components and never depend on table
order, map iteration, timestamps, UUIDs, or incremental collision suffixes.

Normalized zones are sorted by name. Interfaces sort exact selectors before
globs and then lexicographically. Rules sort by priority, canonical source,
canonical destination, protocol (`tcp`, `udp`, `icmp`, `icmpv6`), port scope,
action (`allow`, `deny`, `reject`), and finally ID. IDs affect presentation
only, not precedence. Fingerprints are out of scope.

## Validation API and diagnostics

The core exposes one primary seam:

```text
parse_and_normalize(input: &str) -> Result<ValidationReport, PolicyError>
```

The pipeline separates TOML parsing, structural validation, normalization, and
semantic analysis. `ValidationReport` contains the immutable normalized policy
and deterministic non-blocking diagnostics:

```text
Diagnostic {
  code,
  severity,
  message,
  location,
  rule_ids,
}
```

Diagnostic codes include `LegacySyntax`, `Migration`, `BroadPortScope`,
`Redundant`, and `UnknownOverlap`. Errors such as malformed TOML, invalid
schema, missing required fields, unsupported selectors/protocols, conflicts,
duplicates, migration failures, and invalid schema v2 NAT entries
(`InvalidNat`) are structured `PolicyError` values with stable codes and
actionable context.

Diagnostics sort deterministically by code, involved IDs, source location, and
message. Source locations refer to the original TOML and are not part of
semantic equivalence. `Ok` means static validation succeeded; it does not mean
the policy is resolvable, safe to apply, or free from runtime conflicts.

## CLI

Implemented commands:

Policy commands (`check`, `plan`, `audit`, `explain`) require `-f/--file`;
there is no repository-relative default policy path.

- `manyfw check --file <path>` parses and normalizes a policy, prints warnings
  and informational diagnostics, and exits zero for valid policies with
  warnings. It exits nonzero for any `PolicyError`. For a v1 policy it also
  prints the `Info Migration` diagnostic described in
  [Migrating from v1](#migrating-from-v1); for a v2 policy with NAT entries
  its summary line also counts them.
- `manyfw plan --file <path> [-F|--format auto|human|json]` remains a read-only
  policy summary and is not an executable kernel ruleset. The default is the
  human summary; `json` emits `{"version":1,"kind":"policy_summary",
  "executable":false,...}` with the normalized policy and diagnostics. A v2
  summary also lists NAT entries and notes that the planner blocks v2-only
  shapes. `--file` and `--input` are mutually exclusive.
- `manyfw audit --file <policy> --snapshot <snapshot.json> [-F|--format auto|human|json]`
  evaluates a policy against a previously collected, sanitized observation
  snapshot. It performs no live or privileged collection. A valid complete or
  partial report exits zero; file, parsing, unsupported-version, or rendering
  failures exit nonzero. Findings are not safety or reachability verdicts.
- `manyfw explain <service> --file <policy> --snapshot <snapshot.json> [-F|--format auto|human|json]`
  resolves a stable identity (or a unique short Docker selector) and renders a
  versioned explanation from the snapshot. Ambiguous and unresolved selectors
  emit the typed explanation, candidates, and a nonzero command status; the
  command performs no live collection and never
  claims external reachability or effective firewall enforcement. Explanations
  explicitly retain host firewall state, upstream NAT, cloud security-group
  policy, and host proxies as unknown because those systems are not inspected.
- `manyfw discover [--output <path|->]` performs read-only collection from the
  local Docker Engine Unix socket and the current Linux network namespace,
  composes a sanitized versioned observation snapshot, and writes JSON to the
  requested file or stdout (`-`). On an interactive terminal, stdout defaults
  to a concise human-readable report; when stdout is redirected or piped, it
  defaults to JSON. `-F/--format human|json` selects the stdout format explicitly,
  while `-v/--verbose` includes per-record detail in human mode. File output is
  always JSON. Docker socket, permission, and partial-source
  failures remain represented in the report or snapshot; discovery never reads
  or writes firewall rules. The Docker observation also records Docker's
  networks (name, driver, resolved bridge interface, and IPAM subnets and
  gateways, from the Engine's network listing) when the Engine was reached,
  and the host observation each link's kind (`IFLA_INFO_KIND`) when netlink
  reports it; older snapshots without them stay valid. A partial host
  dimension carries diagnostics naming the failed dump or the record it could
  not state, and the planner repeats them, with the limitation kinds, in its
  `host <dimension> observation is incomplete or unavailable` refusal.
- `manyfw plan --input <planner-input.json> [--bind]` emits a versioned JSON
  planner bundle (`--diagnostic-input` remains an accepted alias). Without
  `--bind` it does not inspect live firewall state, needs no privilege, and
  does not apply the plan. `--bind` additionally performs the same read-only
  owned-state read as `manyfw bind` and emits the bundle already bound; the
  output equals the unbound bundle plus `owned_state_binding`.
- `manyfw plan --file <policy.toml> --observe --experimental [--bind]` (#65
  stage 6) observes this host and plans the policy against it, emitting the same versioned
  planner bundle as `plan --input` (the input is the observation it just
  made). Because its capability probe runs `nft --check` (which can load kernel
  modules), it has Apply's opt-in: it refuses without `--experimental`, and
  without root, before it observes anything; `--experimental` is accepted only
  with `--observe`. (It needs no recovery supervisor: it is read-only.)
  `plan --input` (offline) stays ungated. It is read-only and records no
  transaction: it reads the
  nftables, iptables and Docker state, and probes capabilities with
  `nft --check` of a throwaway `inet manyfw_probe_<digits>` table, which never
  commits and leaves nothing (a table of that name already there is refused,
  never removed). `--bind` binds the bundle to the owned state read BEFORE the
  observation. A plan the planner blocks is still printed, exits 0, and lists
  its reasons on stderr (`plan is blocked: ...`). `--observe` needs `--file`,
  excludes `--input`, and has no `--format`. (Needs `--experimental`, above.) A bare host (no foreign firewall
  state, Docker disabled) plans INPUT, OUTPUT, NAT and the forward default:
  the plan's `preconditions.hooks_without_foreign_chains` records the hooks
  that rest on the observation's proof that no foreign base chain sits on
  them, and `owned_table` records `absent` or the verified table's chains. For
  such a plan ManyFW's INPUT chain is named by the planner
  (`manyfw-input-v4`, `manyfw-input-v6`), where a plan resting on an observed
  chain names the observed resource (`manyfw/input`); the difference is
  intended. Observation and planner failures are reported as
  `observation: ...`, `capability probe: ...` and `planner refused: ...`.

  **One-step Apply preconditions.** Every plan carries an INPUT default. Beside
  another manager's base chain on the INPUT hook in the nftables listing (UFW,
  firewalld, iptables-nft's `INPUT` chain or a hand-written input chain) it is
  applicable only when all of these hold (owner decision, 2026-12-24, ADR-0007;
  KVM guest evidence in run 51796052408; one independent source-review audit,
  repairs not re-audited):

  - the policy is `version = 2`;
  - ManyFW's own table is established (absent or verified, with the ownership
    boundary supported), so INPUT operations are written in ManyFW's chain only;
  - every statement of every listed foreign rule is read, in every family and
    hook;
  - every foreign base chain on INPUT has a readable priority strictly after
    ManyFW's (-300);
  - the conflict analysis reads the chain and proves every allow. A `set` or
    `map` update statement is an undecided match: what follows it in its rule
    may not run.

  A schema v2 plan with a FORWARD deny or deny default also needs every foreign
  base chain on FORWARD to run strictly after -300; otherwise it is refused with
  `a foreign FORWARD chain must run after ManyFW's: chain <family> <table>
  <chain> runs on FORWARD at priority <n>, not after ManyFW's chain (-300)`.

  The plan then carries a notice in `input_warnings` and `explanations`:
  `this host also has INPUT rules (<manager>: <table>/<chain>) that ManyFW does
  not manage and never changes. ...`, which for a deny default says that it
  closes the ports they allow and the policy does not. `<manager>` is `ufw`,
  `firewalld`, `iptables` or `unrecognized manager`, a hint read from names; the
  chain stays `owner: Unknown`. iptables-legacy INPUT rules are named
  `iptables-legacy: <table>/INPUT`. It is printed by `plan --observe`, the Apply
  review and the dry run. It also says that a later conflicting change of those
  rules makes `status` report a conflict, and that the next boot restore
  restores beside rules that only drop or reject allowed traffic and refuses
  the whole policy for anything else.

  Beside it, on any host, a foreign PREROUTING `redirect` or `dnat` to a local
  address that hands an INPUT allow traffic from another port (or, for an allow
  naming a destination, another address) adds one warning per rule and allow to
  the same fields: `redirected traffic reaches an allowed port: <rule location>
  rewrites <family> <protocol> port <original> to <target> before ManyFW's INPUT
  chain, ...` (see the named limit on INPUT denies). It never refuses.

  Otherwise `plan --observe` blocks, and `apply -f <policy>` refuses before any
  change. The reasons include `Ownership { resource: "<table>/<chain>", owner:
  Unknown }` and `one-step Apply is not supported beside another manager's INPUT
  chain (<manager>: <table>/<chain>): <why>. Nothing was changed. ...`, where
  `<why>` names the condition that failed; a shadowed or possibly shadowed allow
  is refused with the conflict diagnostic (`allow rule <id> conflicts with ...`
  or `may conflict with ...`). On a default UFW or firewalld host every IPv6
  allow is a possible conflict (UFW's `rt` drop, firewalld's reverse-path drop).
  A rule that looks up a named set is judged by its elements where the set and
  the rule are of a
  [read shape](SECURITY.md#foreign-named-sets); the finding then ends with
  `(<field> in set <name>, for example <element>)`, `(<field> outside set
  <name>)` or `(protocol in set <name>)`. In the plan's foreign ruleset such a
  match is `{"NamedSet":{"name","constant","expires","condition"}}`,
  `condition` holding the elements as the literal match they make; a named
  verdict map without the `constant` flag adds `"editable":true`.
  Apply, the dry run, `status` and the boot restore repeat the analysis and, for
  schema v2 plans, the fully-read and priority conditions on the live ruleset;
  there the refusal begins `another manager's INPUT chain cannot stand beside
  ManyFW's:`. A foreign FORWARD chain does not refuse ManyFW's own FORWARD
  rules.
- `manyfw apply --file <FILE> --experimental` takes a planner bundle or a TOML
  policy. The file is a bundle when its first non-blank byte, after a UTF-8 BOM,
  is `{`; otherwise it is parsed as a policy; a file that is neither is
  refused with both parse errors. A policy is observed, planned and bound in
  memory by the one pipeline of `plan --observe --bind` and then goes through
  the unchanged Apply path. For a policy, Apply prints and flushes a review
  (every operation by owned chain, the publications the forward default
  closes, the warnings) to stderr before the transaction starts; the
  confirmation token exists only after the start. With `--dry-run` a policy
  runs a `policy_observation` check first, then every check below on the
  bundle it produced. The Apply and dry-run reports gain `plan_source`
  (`bundle` or `policy`) and `operations_by_chain` (every operation by owned
  chain: `input`, `forward`, `output`, `dstnat`, `srcnat`) and `management`
  ([the management-path check](#management-path-protection-67)). These are the
  only additions to those JSON reports: byte-identity covers the planner's artifacts
  and the emitted rules, not the reports, and the golden
  `crates/manyfw-cli/tests/golden/apply-report-bundle.json` shows an old
  bundle's report with `plan_source`, `operations_by_chain` and
  `confirm_instructions` (added by the stage-6 final audit, its text updated
  for #67) added; `management` is added by the live Apply only.

  **Streams (a contract the KVM harness tests).** `apply`, `apply --dry-run`,
  `confirm`, `recover` and `docker-sync` write **stdout: one pure JSON object on
  success and nothing on a refusal**; **stderr: human lines (the review, the
  warnings, one structured `{"output_warnings": ...}` line) and, on a failure,
  the structured diagnostic `{"status": "error", "stage": ..., "diagnostic":
  ...}` as the last non-empty line, exactly one**. A consumer reads stdout as
  the report and the last non-empty stderr line as the diagnostic; it never
  parses all of stderr. For a **policy** Apply the review is printed and flushed
  before the transaction starts (so a refusal after it ends stderr with the
  review and then the one diagnostic). For a **bundle** Apply (reviewed when it
  was planned) the review (the OUTPUT warnings, the plan's IPv6 INPUT warning
  and `review: confirm: ...`, where to confirm from) is printed only after
  every pre-mutation check has passed, at the transaction runner's last guard,
  immediately before the batch is submitted: a refused bundle Apply prints no
  review, only the diagnostic. The one exception: the confirmation deadline is
  checked again after the review is written, so an Apply whose review write
  stalls past it is refused with nothing applied, and stderr ends with the
  review and then the diagnostic.
- `manyfw bind --file <planner-bundle.json> [--output <path>]` is read-only. It
  checks that the bundle is current with its input, reads the ManyFW-owned
  `inet manyfw` table (verifying its marker), and records its canonical
  digest (or `absent`) in the bundle as `owned_state_binding`. Apply refuses
  bundles without this binding. When the plan has FORWARD operations the
  binding also records the FORWARD matching semantics the bundle is reviewed
  under, `"forward_match": "publication-v1"` (a drop matches the translated
  publication, below); INPUT-only bindings carry no such field. Apply (and
  `apply --dry-run`) refuse a FORWARD bundle whose binding lacks it, for
  example one bound when drops matched container addresses, or names other
  semantics: re-plan, bind, and review it again. The binding must capture the state the
  operator reviewed, so bind when the plan is produced and reviewed
  (`plan --input <planner-input.json> --bind`, or `bind` right after
  planning), not at Apply time. An Apply refusal because the owned state
  changed means it changed since review: re-plan and review again.
- `manyfw docker-sync --watch` (#65 stage 5) runs as the docker-sync
  service and keeps the owned `docker:` source set pairs covering the
  identities' running containers; see [`docker:`
  sources](#docker-sources-adr-0007-46-65-stage-5). It only ever creates timed
  elements (alternating between the two sets of a pair to renew) and deletes
  or flushes nothing, on any path; what it stops justifying expires on its
  own within 30 seconds. `--watch` is required, otherwise it is a usage
  error; there is no `--flush`. Outside the enforcement environment it
  refuses with `stage: docker_sync` before creating or taking anything.
- `manyfw confirm` and `manyfw apply` wait up to five seconds for a transaction
  lock another process (docker-sync's step) holds (`apply` only retries its
  start, which fails `Busy` before it changes anything, and never while holding
  the lock; `confirm` never past the confirmation deadline).
- `manyfw forward-check` is read-only (root). For each
  FORWARD drop of the latest confirmed transaction it checks that the Docker
  identity still publishes the host address, port, and protocol the drop
  matches, that no other identity publishes an overlapping tuple, and that
  the live DNAT verifies; it reports `in_sync`, `drifted`, `no_forward_rules`,
  or `unknown` (non-zero exit for drift or unknown). Unknown is never
  reported as in sync. Overlap is per address family: a wildcard publication
  covers every address of its own family only, so another identity's IPv6
  wildcard never overlaps an IPv4 drop, while its IPv4 address does overlap
  an IPv4 wildcard drop. The identity's publication counts when the drop
  covers its observed address (a drop on one address does not cover a
  publication that moved to another address or widened to all of them), and
  its live DNAT is verified against the observed address, container port,
  and container addresses. A recreated or readdressed container behind the
  same publication, including one with a new container port, is not drift,
  because the drop does not match the container. When the plan drops the
  same identity, protocol, and port on several host addresses, each drop is
  checked against that planned set: a publication covered by a sibling drop
  is in sync, while a planned address the identity no longer publishes on
  (loss), or an address no planned drop covers (moved or widened), is drift.
  Any other destination translation for the drop's protocol and host port
  (see Apply below) is `drifted`, naming the rule. A confirmed table written
  when FORWARD drops matched container addresses (before
  `publication-v1`) does not verify against its plan: forward-check reports
  `unknown`. Replace it by re-planning, binding, and Applying a new bundle
  (`manyfw plan --input <planner-input> --bind`, review, then Apply), which
  replaces the owned table.
- `manyfw enable` (#68, root) installs the unit files built into the binary
  (`/etc/systemd/system/*.service`, or `/etc/init.d/*` for OpenRC), then
  enables, restarts and verifies `manyfw-recovery` and, only when the latest
  confirmed plan has a `docker:` source (or, with no known latest one, any
  confirmed plan has), `manyfw-docker-sync`, looking four more times, half a
  second apart, before calling a service active. It enables
  `manyfw-restore` (OpenRC: `boot` runlevel) and verifies that it is enabled,
  but never starts or restarts it: `enable` does not create, replace or delete
  `inet manyfw`, and the confirmed policy is restored at the next boot. It
  refuses, changing nothing, without root and a
  root-owned executable, without a running systemd or OpenRC, when the
  executable is not `/usr/bin/manyfw`, while a transaction is pending or in
  `rollback_failure`, when the confirmed plan cannot be read, and over a unit
  file that is neither marked `# manyfw-unit-v1` nor a ManyFW unit of an earlier
  release. Success prints `{"status":"enabled","service_manager",
  "services":[{"name","state":"enabled_and_active"|"enabled_for_next_boot"}],
  "notes":[...]}` and exits 0; `enabled_for_next_boot` is `manyfw-restore`'s. Any step that fails exits 1 with a structured error (`stage: enable`)
  naming each service's state. When the recovery storage already shows that the
  next boot's restore will refuse, the units are still installed and enabled,
  but the report has `"status":"enabled_restore_blocked"` and
  `"restore_blocker":{"state":...,"details":[reason,remedy]}`, a line goes to
  stderr, and it exits 1. `reason` is what the boot restore would record, and
  `state` is the first of its refusals that applies:
  `recovery_arm_invalid` (an orphaned arm, one that cannot be read, or a bad arm
  of an unfinished transaction), `latest_confirmation_unknown`, `confirmed_record_unusable` (no
  post-Apply fingerprint or checkpoint, or a plan that cannot be executed),
  `recovery_semantics_mismatch`, or `confirmed_artifact_unusable` (missing,
  unreadable, not matching its binding, or not what this build generates).
  Without a confirmed policy nothing blocks (a bad arm aside), so `enable`
  before the first Apply exits 0, with a note that nothing will be restored
  until a policy is applied and confirmed. With one and no blocker, the note
  says only that the stored records are usable: the boot restore still judges
  the host, and restores with a warning when the only obstacle is a shadowed
  allow. The host gates of the restore (nft and kernel
  versions, the live table, admission) are not judged. It holds the transaction
  lock from the pending check to the last service change.

  Under systemd it then runs, starting no unit and without the lock,
  `systemctl show --property=UnitPath` and then `systemd-analyze verify
  --man=no default.target` (debug logging, so that the computed boot transaction is
  named; 30 s for all of it together) and reads the ordering-cycle lines, in the
  form of systemd 255 and of later releases, and the jobs that show what was
  computed. `verify` gets the directories of the running manager's `UnitPath`,
  in their order, as `SYSTEMD_UNIT_PATH` with no trailing colon, so that it
  reads the units that manager's generators wrote; an answer that is not one
  `UnitPath=` line of absolute paths (none quoted or holding `:`), or one without
  `/run/systemd/generator`, means the check could not run. Both commands inherit
  no `SYSTEMD_*` variable and no `DBUS_SYSTEM_BUS_ADDRESS`, and start in `/`.
  A cycle whose members or deleted jobs include `manyfw-restore.service` or
  `manyfw-recovery.service` makes the report
  `"status":"enabled_restore_blocked"` with
  `"restore_ordering_cycle":{"state":"restore_ordering_cycle",
  "cycles":[{"members":["<unit>/<job>",...],"deleted_jobs":["<unit>/<job>",...]}],
  "details":[reported,note]}` (only the cycles naming a ManyFW unit; `note`, as
  the note for cycles between other units, says that the skipped unit can be the
  SSH server or the network), a line
  `ERROR: restore_ordering_cycle: ...` on stderr and exit 1, the units installed
  and enabled. It is a field of its own: `restore_blocker` may be set beside it,
  and `status` does not judge it. Such a cycle counts even from a run that then
  fails, and the notes of the runs before it are kept. When systemd deletes the
  job of one of these units along with the job a cycle's deletion named
  (`Deleting job ... as dependency of job ...`, directly or through other such
  lines), that job joins the cycle's `deleted_jobs`. Deleted so for anything
  else, or to resolve conflicting jobs (`Fixing conflicting jobs ... by deleting
  job <unit>/start`), it is not a cycle: the report has `"restore_job_dropped":
  {"state":"restore_job_dropped","jobs":["<unit>/start",...],
  "details":[reported,note]}`, a line `ERROR: restore_job_dropped: ...`, the same
  status and exit 1. Both fields may be set. A run that only drops a job still
  has its cycles noted. Other cycles block nothing; the run is then repeated up
  to eight times in all, since systemd reports one cycle at a time and deletes a
  job of its choosing. A note then says that a cycle runs through
  `manyfw-docker-sync.service` (`docker:` sources stay unadmitted if the boot
  skips it), or else that it is between other units, and in how many computed
  runs no ManyFW unit was named by a cycle. The transaction counts as computed
  only when systemd logs the enqueued start job and no `Failed to create
  <unit>/start`. A computed transaction without an installed
  `manyfw-restore.service/start` job adds the note `the boot transaction does
  not include manyfw-restore.service: it will not run at boot` when every
  computed run lacked it, and otherwise `in N of M run(s) the boot transaction
  does not include manyfw-restore.service: it may not run at boot`; the last
  note then promises no restore. One without
  `manyfw-recovery.service/start` adds the same kind of note for that unit,
  saying that a pending transaction is not, or may not be, rolled back at boot.
  Neither changes status or exit code. When on the first run `systemd-analyze`
  is missing, is ended by a signal, writes more than 32 MiB, does not finish in
  time or does not show a computed transaction, a note says that the check could
  not run; the status and exit code do not change (the check is advisory, and a
  failure none of these shows reads as an answer). When a later run does so, or
  the 30 s run out, what the earlier runs showed stands and a note says
  `stopped after N computed run(s) of at most 8` and why. The commands start no unit
  and no unit generator; `verify` runs the host's systemd environment
  generators, as root. The result reflects the units as of the last
  daemon-reload, which `enable` has just run, and the order in which systemd
  reports cycles is sampled. OpenRC has no such check: it resolves dependency
  loops itself, deleting no service.
- `manyfw disable` (#68, root) stops and disables ManyFW's services, deletes
  only the verified marked `inet manyfw` table by kernel handle under the
  transaction lock, removes the marked unit files, and keeps `/var/lib/manyfw`.
  It refuses without root or a supported service manager and while a
  transaction is pending or in `rollback_failure`. Success prints
  `{"status":"disabled","service_manager","services":[{"name","state":
  "removed"|"disabled"|"not_installed"}],"notes":[...]}`; anything not undone
  exits 1 (`stage: disable`). After a later `enable`, the next boot restores the
  latest confirmed policy. Both commands first record as `failure` any
  transaction that stopped in `Preflight` or `Checkpoint` and whose lock is
  free ([security model](SECURITY.md#services-boot-restore-and-status)).
- "Latest confirmed" is the confirmation order written by `confirm`, never a
  clock or a file time; `status`, `forward-check` and the boot restore refuse
  when it cannot be told. A later confirmation supersedes records without a
  valid order that existed when it was made ([security
  model](SECURITY.md#services-boot-restore-and-status)).
- `manyfw recover --boot-restore` (#68, root; run by `manyfw-restore`) recreates
  an absent `inet manyfw` from the latest confirmed transaction with one
  exclusive-create batch, after the integrity checks and the boot-time subset of
  Apply's admission ([security model](SECURITY.md#services-boot-restore-and-status)).
  Under systemd, when `firewalld.service` is active or activating, it first
  waits up to 30 s for firewalld's D-Bus property `state` to be `RUNNING` or
  `FAILED` and otherwise refuses (`firewalld has not reported that its rules
  are loaded (...)`, or `cannot tell whether firewalld.service is part of this
  boot (...)`); with a pending transaction, no confirmed one, the table already
  present, firewalld `inactive` or `failed` with no job, or OpenRC, it does not
  wait. While the unit is `deactivating` or has a job pending it is looked at
  again within the same 30 s, and refused if it has not settled (`firewalld.service
  was still <ActiveState>[ with a job pending] after 30 s`). One seen up or
  starting that ends `inactive` or `failed` with no job is refused
  (`firewalld.service stopped running while it was waited for`); one first seen
  `deactivating`, or down with a job pending, that ends so is left out, with no
  `waited_for`. An answer without both the `ActiveState` and the `Job` line
  cannot be told and refuses. A wait adds
  `"waited_for":[{"manager":"firewalld","state":"RUNNING","waited_ms":N}]` to
  the result (`state`: `RUNNING`, `FAILED`, or `unreported` with a refusal);
  the field is absent otherwise, and records without it stay valid.
  When the only obstacle is foreign rules that drop or reject (or may) what
  allow rules accept, and the policy translates no addresses, it restores
  ([security model](SECURITY.md#services-boot-restore-and-status)): `status`
  stays `restored` (`already_present` on a later run in the same boot),
  `detail` ends with `; WARNING: foreign rules drop or reject traffic that
  these allow rules accept: <ids> ...` (ten ids at most), the same text goes to
  stderr, and the result adds `"shadowed_allows":[{"rule","finding"}]`; the
  field is absent otherwise, and records without it stay valid.
  It prints `{"status","transaction_id","detail","boot_id","unix_time",
  "confirmation_head"}` (the newest confirmation sequence then, 0 when none) and
  exits 0 for `restored`, `already_present`, `no_confirmed_plan` and
  `deferred_to_recovery`. A refusal (nothing changed) or a failed verification
  exits 1 (`stage: apply_or_recovery`). Every outcome is also recorded in
  `/var/lib/manyfw/boot-restore.json` (`refused` and `failed` included) when the
  storage exists and is trusted.
- `manyfw status [-F|--format auto|human|json]` (#68, root, read-only) reports,
  as `{"version":1,"overall",...}`: `confirmed_plan` (state, transaction,
  `confirmed_at_unix` from the record file's time, for information only,
  summary), `pending_transaction`, `owned_table` (`in_sync`, `differs`,
  `missing`, `unconfirmed`, `none`, `unknown`), `recovery_supervisor`
  (`running`, `not_running`, `not_enabled` when running but not enabled, which
  Apply refuses too, `unknown`), `restore_blocker` (`none`, with a detail for
  each superseded damaged confirmation and each record file others can read, one of `enable`'s blocker states, found
  by the same read-only check, `untrusted_executable` when the restore is enabled
  and `/usr/bin/manyfw`, the executable its unit runs, cannot be inspected or is
  one other users could replace, or `unknown`; any blocker makes the report not
  healthy), `boot_restore` (this boot's outcome,
  `pending_next_boot` when `enable` enabled it in this boot and it has not run,
  `restored_with_shadowed_allows` when it restored beside foreign rules that
  shadowed allows, with one `at boot: <finding>` detail per shadowed allow;
  it degrades the report only while the current `conflicts` is not `clear`
  (`refused`, `unknown` or `not_checked`; a later run of the same boot that
  refused or deferred reports its own outcome, with those `at boot:` details),
  `superseded_by_later_confirmation` when it was `refused`, `failed` or
  restored with shadowed allows and a
  policy confirmed afterwards is `in_sync`, `never_run`, `not_run_this_boot`,
  `not_enabled`, `unknown`; under systemd the restore is enabled only when
  `systemctl is-enabled` prints `enabled`, so `enabled-runtime` is
  `not_enabled`, and a state not understood, a signal or an unreachable manager
  is `unknown`; the same holds for `recovery_supervisor`, and Apply refuses
  unless it prints `enabled` for `manyfw-recovery.service`), `docker_sync` (`healthy`, `not_needed`,
  `not_running`, `unsynced`, `drifted`, `docker_source_replan_required` when a
  planned `docker:` source network has another ID, bridge or subnets, another
  ifindex within one boot, or cannot be proven to be the planned one after a
  reboot, which only a new plan and Apply ends, `unknown`, also when what would
  tell whether a source network is the planned one cannot be read, or
  docker-sync has not recorded a re-correlation yet; its `details` also
  hold one line per network re-correlated in this boot, `Docker network <name>
  re-correlated after a reboot: bridge <bridge> ifindex <planned> -> <now> (boot
  <boot ID>, by <writer>, at unix time <seconds>)`, and a re-correlated source
  that is in sync is `healthy`), `nat_host_addresses`
  (`none`, `current`, `changed`, `unknown`), `conflicts` (when `refused`, a
  second detail says what the next boot restore would do. When manyfw-restore is
  not enabled, `restore_blocker` names a blocker, or a transaction's
  rollback failed (the restore defers to recovery), it says that the restore
  will not restore the policy and why. For another transaction pending past its
  checkpoint it says that the restore will not restore the policy `if the host
  reboots while transaction <id> is still pending`. When what would stop it
  cannot be read, it says that this cannot be told. Otherwise it says whether the restore would
  restore the policy with a warning, restore it, or refuse (with the reason, at
  most 600 characters), on the rules loaded now without the confirmed plan's
  table; where the outcome differs between the host's current addresses and
  loopback alone, as before the network is up, it says both; when the rules
  cannot be captured, or an `inet manyfw` table that is not the confirmed plan's
  is loaded, it says the outcome cannot be told; Apply's admission of
  the confirmed plan now: `clear`, `refused` with the reason, `unknown` when it
  refuses while evidence is missing, such as Docker unreachable or unreadable
  legacy tables, addresses or links, `not_checked`), `ssh_access` (a note, see
  [below](#ssh-ports-the-confirmed-policy-closes)) and `docker_publications`
  (the `forward-check` report, which `forward-check` still prints alone). Each
  item carries `details`. `overall` is `healthy`, `degraded`, `unknown` or
  `no_confirmed_plan`; anything that cannot be observed is `unknown`, never
  healthy, and a recovery supervisor that is not running is never healthy. It
  exits 0 only for `healthy`; without root it exits 1 with `stage: status`.

  <a id="ssh-ports-the-confirmed-policy-closes"></a>`ssh_access` is
  `closed_by_policy`, `none`, `unknown`, or `not_checked` without a readable
  confirmed plan. It never changes `overall` or the exit code: closing SSH may
  be deliberate. It is judged by port. A port is closed only when, for every
  address and family an SSH listener serves it on, the confirmed INPUT policy
  has a deny or reject default for the family, blocks new connections from every
  source, and ManyFW's own NAT brings no other TCP port to it. For a wildcard
  listener, a family the host has only link-local addresses (`fe80::/10`,
  `169.254.0.0/16`) in is not counted, unless the host has no other address. An
  SSH port reached
  in one family (an IPv4-only allow for sshd on `0.0.0.0` and `[::]`) has no
  detail. A partial allow (a source, interface or destination restriction)
  counts as allowed. Each detail then names one listener and family of a closed
  port, never loopback or a socket bound to a device. A listener is
  SSH's when an `sshd` or `dropbear` process holds it that is not the child of
  one and holds no connected TCP socket (so a session's forwarded port is not),
  or when only PID 1 is known to hold it and an active `ssh.socket` or
  `sshd.socket` lists it (`systemctl show`). Each detail reads `SSH listens on
  <address>:<port>, and the confirmed policy blocks new <IPv4|IPv6> connections
  from every source to it while it is loaded, now and after a reboot: to reach
  SSH there, apply a policy that allows TCP port <port>`. `unknown` says that
  the listeners, their holders or this host's addresses cannot be read, or that
  whether a closed port PID 1 holds is SSH's cannot be told; the same rule by
  port applies to it.
- `manyfw apply --file <planner-bundle.json> --experimental --dry-run [-t|--timeout N]`
  runs every Apply admission check below without mutating anything: the
  experimental opt-in and timeout bounds, root with a root-owned
  non-replaceable executable, a working nft and an active recovery supervisor
  (the `apply_environment` check; it was `isolated_guest` while Apply required a
  marked guest), bundle currency and binding format, FORWARD
  Docker revalidation, the ruleset fingerprint and transaction-plan
  construction, read-only recovery-state inspection (unsafe directories,
  blocking recovery arms, and pending or rollback-failure transactions refuse;
  missing directories or permissions Apply would tighten are warnings), plan
  admission (structure/ownership, bypass hooks, live
  foreign-conflict and legacy analysis), the owned-state binding, that the
  live owned table is one rollback could restore (the check Apply repeats at
  checkpoint under the lock), live FORWARD targets and other destination
  translations, and the generated nftables JSON change artifact validated
  with `nft --check`, which never commits. It creates no transaction record,
  recovery arm, or storage directory and takes no transaction lock. Success
  prints `{"status":"would_apply","warnings":[...],"checks":[{"name","status"}...]}`;
  a refusal exits non-zero with a structured error (`stage: apply_dry_run`)
  naming the refusing check. A live race between the dry run and a later
  Apply is not excluded; Apply repeats every check.
- `manyfw apply --file <planner-bundle.json> --experimental [-t|--timeout N]
  [--allow-management-change]` is an
  experimental operation, not a supported production firewall manager: it
  changes this host's firewall, behind the confirmation deadline and automatic
  rollback. It requires root, a root-owned executable
  that other users cannot replace (see the
  [security model](SECURITY.md#experimental-supervisor-trust-boundary)), an
  active explicitly installed recovery supervisor (verified `manyfw-recovery.service` under
  systemd or the installed `manyfw-recovery` OpenRC service), a matching
  applicable planner bundle, and input-hook composition admitted by the
  reviewed [Issue #24 contract](specs/issue-24-linux-enforcement.md). The input
  hook need not otherwise be empty, but unsupported, incomplete, or unknown
  composition fails closed. Only the narrowly reviewed ManyFW-owned `inet`
  input table is changed. Default actions are translated
  with explicit family-scoped nftables fallback rules, never as an unscoped
  `inet` chain policy. Unsupported or stale plans fail before mutation.
  Foreign-rule conflicts are re-analyzed against the live state before
  mutation and again under the transaction lock. If foreign rules (kernel
  handles ignored) differ from those the bundle observed, Apply proceeds only
  when that live analysis passes and adds a `warnings` entry saying the
  reviewed diagnostics may be outdated. ManyFW-owned state is stricter: under
  the transaction lock Apply refuses when the live `inet manyfw` table no
  longer matches the bundle's `owned_state_binding`, so a bundle bound before a
  newer ManyFW transaction cannot overwrite it. The binding records the owned
  state at bind time, not when the planner input was observed: binding an old
  planner input after a newer transaction binds it to that newer state. Replacement and rollback delete the
  owned table only by the kernel handle of the verified, marked table in the
  same atomic batch. When the plan has FORWARD drops, Apply also refuses live
  netdev or unknown-hook base chains and any foreign nftables rule using
  `tproxy`, `queue`, or the `TPROXY`/`NFQUEUE` targets (and any readable
  iptables-legacy rule with a `TPROXY`, `NFQUEUE`, or `QUEUE` target), which can carry
  traffic past the drop. Each drop matches the original destination of a
  forwarded connection whose destination was translated (`ct status dnat`,
  `ct original` host address when the publication names one, host port, and
  protocol), not the container address, so it keeps covering a recreated or
  readdressed container. `ct status dnat` does not say which manager
  translated the connection, so the drop also matches any other translation
  to that port. Owner decision (2026-12-03): for any FORWARD drop, with or
  without a host address, Apply and `apply --dry-run` refuse while the
  readable ruleset holds another destination translation for the same
  protocol and host port: a native `dnat` or `redirect` statement in any
  foreign nftables table, or a `DNAT`, `REDIRECT`, or `NETMAP` rule in the
  iptables-nft `nat` table (the `*nat` section of `iptables-save -c`) or in an active
  iptables-legacy `nat` table. An xtables target listed in nft JSON (its
  tuple is opaque there) counts unless it correlates with a rule of the
  same chain, position, target, protocol, and port in that family's
  nat dump, which is then judged instead. Only a
  translation to the publication's own container address and port is
  excepted, read from the same `addr`/`port` fields the NAT verifier reads:
  Docker's mapping, or the same translation made by another manager, which
  the drop also matches. Only protocol and port predicates before the
  translation can rule a rule out: `meta l4proto`, `ip protocol`, a
  transport header match, the iptables `-p` with a known transport, and
  destination port matches. `ip6 nexthdr` and an `-p` naming an IPv6
  extension header never do, because an extension header can sit in front
  of the transport. iptables rules are parsed option by option (quoted
  values are data), and an IPv6 `--to-destination` carries a port only in
  brackets (`[addr]:port`). A translation whose protocol or port cannot be
  read refuses (unknown is not safe). A translation added after
  Apply is matched by the drop and is caught only by `manyfw forward-check`,
  which reports it as `drifted`. Apply still refuses a bundle whose planned
  container targets no longer match live Docker, and its output says that a
  later translation or a publication moved to another host port or address
  needs re-plan, bind, and Apply (`manyfw forward-check` reports both). Apply
  returns a one-time confirmation token and automatically rolls back
  unconfirmed changes at the bounded deadline. The ruleset fingerprint is
  `restrict-v1:<residual>:<whole>` (both SHA-256): `whole` of the canonical
  ruleset, `residual` of the same without foreign set elements and without the
  [restrict-only objects](#restrict-only-objects). The canonical form removes
  handles, timed elements' countdowns, counters' `packets` and `bytes` and
  quotas' `used`. Records of main and v0.5.0 hold `whole` alone, taken of a form
  that removed every `packets` and `bytes`: they are compared with this form, so
  they match only where no quota is listed, and otherwise `confirm` rolls back.
  The checkpoint also holds both digests of the foreign objects alone (`inet
  manyfw` left out), of a listing whose residual is the plan's, and after the
  batch they are taken again of the listing the post-Apply fingerprint is read
  from: without this, a change landing between the last comparison and that
  listing would become the expected state. A different residual rolls back.
  When the residual is unchanged but the whole is
  not, before the batch, after it, during verification or at `confirm`, one
  capture is admitted again as Apply admits, and the change proceeds only if it
  passes; `confirm` checks the deadline again afterwards. An admission that
  could not be made or refused is recorded on the transaction and follows the
  ownership error that `apply` or `confirm` print
  (`…; the changed ruleset was not admitted again: <reason>`; the reason may
  be that it could not be captured). The
  recorded post-Apply fingerprint is the one read right after the batch.
  A change made and undone between two of these listings is not seen. Recovery
  never admits again. After reboot, if the ManyFW
  table is already absent and the recorded checkpoint expected no ManyFW table,
  recovery may mark the scoped transaction restored without modifying foreign
  ruleset state. For a nonempty checkpoint, recreation of an absent table
  requires a proven boot-ID change, an intact transaction-bound checkpoint and
  matching durable recovery arm/deadline, and a currently compatible input hook.
  Only the adapter's validated single-table checkpoint grammar is accepted;
  unknown listing formats fail closed. The atomic batch exclusively creates
  `inet manyfw` with its ownership marker in the same exclusive declaration
  and emits explicit `add chain`/`add rule` commands from the validated
  checkpoint in the same atomic batch. It never relies on nested objects in a
  `create table` declaration or an empty unmarked table followed by declaration
  replay. It refuses a
  racing table creator, and verifies the restored owned
  state. An exactly restored table is an idempotent no-op; a present divergent
  table is never overwritten. Same-boot disappearance does not authorize
  recreation. This exceptional reboot path does not require foreign state to
  equal the pre-reboot whole-ruleset fingerprint. Ordinary recovery decides
  from the ManyFW table when it can prove where that table stands (below);
  otherwise it keeps the whole-ruleset concurrency guards described here.
  Uncertain or divergent ManyFW-owned state
  remains a visible critical failure. Interrupted apply recovery without a
  durable post-apply fingerprint additionally requires the exact reviewed
  owned table/chain/rule state, including `type filter` and `policy accept`,
  and an unchanged foreign-ruleset fingerprint persisted in the integrity-bound
  checkpoint. This fingerprint excludes only `inet manyfw` objects and volatile
  handles, countdowns, counter values and quota use. Forwarding/NAT divergence is refused before rollback writes;
  older checkpoints missing this fingerprint cannot authorize that ordinary
  interrupted path. The separately authorized reboot exception is unchanged.
  Inspected disposable-KVM run `mfw-20261107T233747Z-573265` supports
  the nonempty-checkpoint reboot remediation; dedicated source and runtime
  architecture/security review found no code findings for that remediation.
  Under that historical gate, full #24 acceptance was considered blocked by
  missing Tailscale interoperability evidence. The current owner-reconciled
  generic/specialized separation is defined in the issue #24 contract above.
  evidence-retention review found that `/run` batch logs were lost across boots.
  The harness now uses persistent
  `/var/log/manyfw-issue24/production-batches.log`. Final retention run
  `mfw-20261107T234657Z-576778` supersedes that pending validation: archived
  `production-nft-batches.txt` retains pre-reboot batches and exclusive checkpoint
  restoration at lines 115–117. Its gate records 32 named Passed scenarios plus
  Passed harness completion; Tailscale is the sole NotApplicable blocker and
  `release_eligible` remains false. Guest destruction was verified. The tested
  worktree digest is `20631b7b68bdec08aee94d2e192b67760c7d4654756e255ca606823ec436b505`;
  the CLI digest is unchanged (see [test matrix](TEST-MATRIX.md#latest-24-production-code-kvm-candidate-evidence)).
  That historical run did not include the later 104-case packet suite or final
  source/runtime review. Current bounded generic acceptance and its evidence are
  recorded in ADR-0005 and the [test matrix](TEST-MATRIX.md#issue-24-final-generic-linux-evidence).
  This does not authorize production or development-host mutation, establish
  Tailscale compatibility, or satisfy #8's separate prerequisites.
  A malformed or mismatched recovery arm for a known
  transaction routes the persisted transaction through guarded rollback (or
  aborts before mutation) rather than silently leaving it pending. The worker
  also scans durable pending records for missing arm requests; orphaned arms or
  unreadable transaction storage are surfaced as critical and block new applies
  rather than being silently ignored.
- `manyfw confirm <transaction-id> [--console]` confirms a verified pending apply
  by reading the one-time token from stdin, so it is not exposed in process
  arguments or command history. The transaction ID is the `transaction_id`
  Apply printed. It is refused from a connection that was already open when the
  change was applied ([below](#management-path-protection-67)).
  `manyfw recover` requires exactly one of `--watch`, `--rollback`, or
  `--boot-restore`.
  `manyfw recover --watch` runs the separately supervised worker under the
  packaged systemd unit or OpenRC service; operators
  install it explicitly, with `manyfw enable`. If an automatic rollback
  attempt fails, the worker retains the durable critical record and matching
  recovery arm, then retries at a throttled interval only while the arm and
  transaction identity still match. Each retry uses the same checkpoint and
  ownership guards; repeated identical diagnostics are deduplicated and the
  retained rollback diagnostic history is capped at 16 entries. A failure
  remains visible and is never reported as recovered. If automatic recovery cannot resolve it, an operator must
  investigate/remediate and may retry the transaction with
  `manyfw recover --rollback <transaction-id>`. This root-authorized manual
  retry is available even while the recovery supervisor is inactive; it still
  enforces root, protected storage, transaction locking,
  checkpoint integrity, ownership/fingerprint checks, scoped restoration, and
  actual resource verification. It does not relax Apply's active-supervisor
  prerequisite or replace independent recovery for unattended interrupted
  transactions. Rollback is decided from the ManyFW table alone (owner
  decision 2026-12-03, #56) whenever that table proves where it stands. It
  is compared, in the same canonical form as the owned-state binding
  (counters, handles, and listing `metainfo` removed), with the checkpoint
  and with what the transaction applied. At the checkpoint, nothing is
  written. Exactly as applied, it is restored to the checkpoint whatever
  other managers changed meanwhile (a recreated container, a firewalld
  reload), and their state is left as they made it; the restore is built
  from a fresh listing that must itself prove "as applied" and deletes that
  listing's kernel handle, so a table replaced after the decision refuses
  rather than being deleted. A ManyFW table in this build's format that is
  neither (another manager's marked table, a tampered one, or one missing
  while the checkpoint had one) refuses outright; so does an unreadable
  table, reported as the read error itself. The whole-ruleset fallback is
  kept only for a record whose owned state this build cannot reconstruct
  (one created by an earlier ManyFW, for example when FORWARD drops matched
  container addresses, or without typed operations), only on the
  operator's `manyfw recover --rollback <id>`, and only with a post-Apply
  fingerprint recorded on the success path: it then proceeds only when one
  listing of the full ruleset still equals that fingerprint, and the restore
  deletes the owned table's handle from that same listing. A failed or
  ambiguous Apply never records a post-Apply fingerprint; what was live
  after the failure is kept as a diagnostic only, so it can never authorize
  deleting what another manager installed. A refusal keeps the transaction
  as a critical `rollback_failure`: undo the change to the ManyFW table,
  then run `manyfw recover --rollback <id>`.

  Upgrades must be quiescent: no pending transaction, and the recovery
  supervisor restarted on the installed binary before the next Apply. Every
  transaction records the recovery semantics it was created under
  (`manyfw-recovery-semantics:publication-v1+fence-v1+chains-v13`; `chains-v2`
  since #65 stage 2, when owned tables may carry the schema v2 layout,
  `chains-v3` since its audit changed that layout: a v2 allow's translated
  target, the exemption's bound bridge links, the whole-order checkpoint
  grammar, `chains-v4` since a v2 allow may exclude its DNAT's ingress
  bridge, `meta iifname != B`, `chains-v5` since #65 stage 3, when an
  owned table may carry the output chain at priority -180, `chains-v6`
  since #65 stage 4, when it may carry the nat chains and their derived
  accepts, `chains-v7` since its audit changed those accepts, `chains-v8`
  since #65 stage 5, when it may declare `docker:` source sets whose
  elements every canonical form excludes, `chains-v9` since the KVM fix
  that makes a `docker:` source's FORWARD accept exclude every Docker bridge
  as output interface, `chains-v10` since the audit that declares the
  sets `flags timeout` and adds their elements with the fixed timeout, and
  `chains-v11` since the owner decision that makes every source a pair of
  sets, the accept emitted once per set, and docker-sync add-only, and
  `chains-v12` since the DHCPv6 client accept of the IPv6 INPUT baseline, and
  `chains-v13` since the `host:published` and `docker:*` accepts and the
  bridge-name exemption), and
  the
  worker's
  arm acknowledgement carries the same semantics with its package version
  and the SHA-256 of its running executable; Apply refuses, before changing
  anything, unless all three match its own. Automatic recovery does not
  roll back a pending record created without this build's semantics (an nft
  batch it submitted may still be running without holding the lock): it
  leaves it a critical `rollback_failure` whose diagnostic tells the operator
  to make sure no nft process of that transaction is still running (wait for
  it or kill it), check the table, and run `manyfw recover --rollback <id>`;
  that manual path is still allowed. Cross-version recovery is not built.

  Every nft batch is submitted by an `nft` child that inherits the
  transaction lock and holds it until it exits; if the submitting process
  dies first, recovery waits (the transaction stays pending) until that
  batch has committed or failed instead of deciding while it can still
  commit. The child is also killed with the thread that spawned it
  (`PR_SET_PDEATHSIG`, re-checked against a parent that already died), and
  ManyFW submits from the main thread, which lives for the whole
  transaction, so that direct child outlives the CLI by at most the kill
  delivery. The signal does not reach processes the child itself starts (for
  example the children of an `nft` wrapper); they inherit the transaction
  lock, so recovery keeps waiting until the last of them exits.
  If an expired transaction's lock stays held for more than 60 seconds, the
  worker reports it as critical, naming the likely holder, and keeps
  waiting. The worker starts with only the root check, so it can
  expire (abort) waiters that never mutated even while its nft does not
  run; on each pass it also records as `failure` a `Preflight` or `Checkpoint`
  transaction whose lock is free (its Apply died before it could change
  anything); it handles an expired request before, and independently of, the
  readiness check (nft runs, build identity known) that gates a new
  acknowledgement, and samples the deadline again right before writing one.
  A refusal raised by Apply's last read-only revalidation, before the nft
  batch is submitted (for example a container recreated since the bundle was
  bound), is different: nothing was changed, so the transaction ends as
  `failure` without a rollback attempt and the next Apply can start at once.

Apply is not enabled by default: it needs `--experimental`. Since the owner
decision of 2026-12-09 it does not need a marked disposable guest and may run
on a real host; agents and the repository's tests never run it on a
development or WSL host. The KVM test harness verifies disposable VM identity
from outside the guest and keeps its own marker for its own bookkeeping; the
product ignores it. A
successful input-chain rule is not a global reachability guarantee.

All human-readable CLI commands accept `--color auto|always|never`. `auto`
colors only terminal output, respects `NO_COLOR`, and leaves JSON untouched.
`audit`, `explain`, `discover`, and `plan --file` share `-F/--format
auto|human|json`, where `auto` is human on a terminal and JSON otherwise.
`discover` defaults to `auto`; the others default to `human` so existing
pipelines keep their output.

The CLI must present diagnostic codes and actionable messages. Diagnostic data
must remain suitable for future JSON output and CI automation.

Discovery examples:

```sh
manyfw discover                         # human report in a terminal
manyfw discover --format json           # JSON to stdout
manyfw discover --output snapshot.json  # JSON file
manyfw discover -F human -v --color always
```

Planning and binding at review time (Apply itself is experimental and opt-in):

```sh
manyfw plan --input planner-input.json > plan.json            # unprivileged
sudo manyfw plan --input planner-input.json --bind > bound.json  # review this
```

Experimental Apply is documented separately from ordinary read-only CLI use
(`--experimental`, an operator on a real host, by owner decision of 2026-12-09;
agents and this repository's tests never run it on a development or WSL host).

### Restrict-only objects

What a fingerprint's residual leaves out besides foreign set elements, from the
`nft -j list ruleset` listing alone. Only in `ip`, `ip6` and `inet` tables other
than `inet manyfw` that carry no key beyond their name (a `dormant` one does)
and hold no base chain but `filter` ones:

- a rule, with no key beyond its place, handle and comment, whose statements are
  matches of `payload`, `meta` or `ct` fields (or a bit mask of one) against
  literal values, anonymous sets, prefixes, ranges or a named set; anonymous
  counters; an `xt` match named `multiport`; and one final `drop`, `reject`, `xt`
  target `REJECT`, or `jump` to a chain left out by the next rule;
- a regular chain, or a `filter` base chain with policy `accept` on `input`,
  `forward`, `output`, `prerouting` or `postrouting`, whose every rule is such a
  rule or a `return` preceded by counters only, and that nothing but such a
  `jump` refers to: the chain and its rules, such a `return` included. A chain
  that a `goto`, a verdict map or a rule that does more refers to stays whole,
  as does a cycle or a chain nested deeper than 16 jumps;
- the declaration of a set with flags at most `constant`, `interval` and
  `timeout` that no remaining object names;
- a table left with nothing.

Everything else stays: maps, flowtables, stateful objects, other families, `nat`
and `route` chains with their whole table, and any statement or key not listed.
So two rulesets with the same residual differ only in which packets are also
dropped or rejected, and in set elements. One exception follows from that: a
packet dropped earlier never reaches what counts it, so an added drop changes
what a later `limit`, `quota`, `ct count` or `numgen` statement, or a rule that
records addresses, has seen, and with it what those later decide, for other
packets too (a `limit` that accepts up to a rate accepts more of the rest).

## Testing contract

Core tests use `parse_and_normalize` as the primary seam and verify observable
policy behavior, not private implementation details. Coverage includes valid
and invalid fixtures, unknown fields, missing defaults, migration errors,
selectors, CIDRs, interfaces, protocols, ports, actions, IDs, priorities,
overlap categories, diagnostics, ordering, legacy normalization, and IPv4/IPv6
compatibility.

CLI acceptance tests execute the real binary and verify stdout, stderr, and
exit codes. Property-based tests are appropriate for interval normalization,
idempotence, ordering independence, and duplicate elimination. Golden tests may
lock the normalized representation and diagnostic codes once their format is
stable.

## Management-path protection (#67)

ADR-0007 §2. The *management connection* is every inbound TCP connection held by
the nearest process among the command and its ancestors below `init` that holds
one: a non-listening socket whose local port has a listener on this host.
IPv4-mapped IPv6 tuples are treated as IPv4. Limits are in the
[security model](SECURITY.md#remote-management-lockout-protection).

**Dry run and Apply.** Before any mutation (dry run check `management_path`,
after `transaction_plan`), a new connection with the same client address, local
address and port is evaluated against the planned owned chains: ManyFW's
`dstnat`, then INPUT in emitted order (first match, family default). The input
interface is the one non-`lo` interface holding the local address, otherwise
unknown (which matters only if the outcome depends on it). The check is about
new connections and promises nothing for the running one: schema v2 accepts
established connections before the rules, schema v1 only after its explicit
INPUT rules, so a v1 deny also stalls the session that matches it. A *local hop*, a
management connection whose client is loopback or an address this host holds
(IPv4-mapped included), is undecided whatever the rules say: it does not prove
the remote path. The refusal reason
starts `management path:` and names the client, the local address and port and
the deciding rule or default. A translation that keeps the port and changes the
destination address is accepted only if one listening TCP socket, of any
process, serves both addresses (a wildcard of the family, not bound to a
device, with no other socket on either); none listed on the new address gives
the `would cut` reason (`nothing listens on <address>:<port>`):

| Reason | Meaning |
| --- | --- |
| `the planned policy would cut a new connection ...` | a drop or reject, or ManyFW's `dstnat` forwards it to another host |
| `it cannot be told whether the planned policy accepts a new connection ...` | the plan does not decide it: an ambiguous input interface, a `docker:` source set, a translation to another port, or to another address where a different or device-bound socket may answer, the sockets cannot be read, or the host has a VRF device |
| `it cannot be told whether the planned policy accepts a new remote connection ...` | the management connection is a local hop |
| `cannot determine the connection this command runs over ...` / `cannot read this host's addresses ...` | detection failed |

`--allow-management-change` turns each of these into a warning; it changes
nothing else. With no management connection, each SSH listener (port 22, or any
listener of an `sshd` or `dropbear` process) to which the plan drops new
connections from every source is a warning, per family
(`... drops new IPv4 connections ...`); `[::]` is judged for both. A scan that
cannot read a process that still exists is itself a warning.

The `management` field of both reports is
`{"connections": [{"client": "<ip:port>", "local": "<ip:port>"}], "check": C}`,
with `C` one of `new_connection_accepted`, `overridden` (a reason above was
overridden) or `not_detected` (`connections` empty).

**Snapshot.** After the batch commits, under the transaction lock, Apply writes
`/var/lib/manyfw/transactions/<hex id>.connections` (root-only, the record file
checks): `{"version": 1, "connections": [{"client": ..., "local": ...}]}`, every
non-listening TCP socket and the management connections detected before the
change. The record binds its digest in `progress`
(`connection_snapshot:<sha256>`). If it cannot be taken or stored, the change is
rolled back. The file is removed when the record is saved as confirmed, rolled
back or failed; a removal failure is a warning on stderr.

**Confirm.** Under the transaction lock, after the deadline, state and token
checks, `confirm` succeeds only if the management connection is absent from the
snapshot and is not a local hop (a loopback, held or locally routed client), or there is none, `--console` is given and the
controlling terminal is `/dev/ttyN`, `/dev/ttyS*`, `/dev/ttyAMA*` or `/dev/hvc*`. It refuses with
`confirmation refused: ...` (exit non-zero, the transaction stays pending): a
connection already open at Apply; a local hop; no management connection without
`--console`;
`--console` with a management connection or without a console terminal; a
missing, altered, unreadable or corrupt snapshot (including a transaction an
earlier build started); failed detection or unreadable host addresses. The
deadline is checked again after these, and an expired one rolls back as the
first check does (`transaction deadline has expired`). The record format is otherwise
unchanged, so the recovery semantics are not bumped: rollback never reads the
snapshot.

`confirm` prints `{"status":"confirmed","transaction_id"}` and exits 0. When
another manager's rules moved after the batch, during verification or at
`confirm` and were admitted again, it also prints a note on stderr to run
`manyfw status`, and the JSON has `"foreign_rules":"changed_and_readmitted"`
(the key is otherwise absent). When
the record was replaced but syncing it failed, the status is
`confirmed_durability_uncertain`, with a `detail` also warned on stderr, and it
exits 0: the transaction is confirmed.

## Not implemented in this issue

- Docker event discovery beyond docker-sync's (#65 stage 5) use of the
  event stream as a resynchronisation trigger.
- General-purpose firewall-state inspection beyond the experimental adapter's
  narrowly scoped ownership/preflight checks.
- Host resource identity resolution beyond observed host records.
- Runtime expansion of interface globs.
- ICMP type/code filters.
- General-purpose nftables or iptables translation. The experimental nftables
  adapter supports only the bounded operation allowlist documented above. Per
  ADR-0006, nftables is the only enforcement backend; iptables is observed
  only and will not gain an execution adapter.
- General-purpose enforcement. The experimental nftables `apply`, `confirm`,
  rollback, and recovery path is opt-in (`--experimental`) and, by owner
  decision of 2026-12-09, may run on a real host (ADR-0007); it is not claimed
  production-ready, a confirmed policy is restored at boot only after `manyfw
  enable` (evidenced on KVM guests only, see docs/TEST-MATRIX.md), and the lockout
  protection (the confirmation deadline and the
  [management-path checks](#management-path-protection-67)) is limited as the
  security model says.
- Reachability proofs or claims that a policy protects a host.
- KVM evidence for the remaining #65 stages (#69): the lockout protection
  (stage 7, #67) and boot restore, `enable`/`disable` and `status` (stage 8,
  #68) are implemented and evidenced by the `vps-host` suite on disposable KVM
  guests (run 51643647738, see docs/TEST-MATRIX.md), not on a real VPS. Host
  authorization was dropped by the owner on 2026-12-09.
  Stage 2 (INPUT and FORWARD derivation, FORWARD allows and default,
  connection state), stage 3 (OUTPUT), stage 4 (NAT), stage 5 (`docker:`
  sources and docker-sync) and stage 6 (live observation and the one-step
  command) are implemented (experimental; KVM evidence in `docs/TEST-MATRIX.md`).

Future planners must verify target resolution, backend capabilities, effective
managed scope, unresolved overlaps, and ownership boundaries before producing
or applying kernel rules. A default action must never become a global INPUT or
FORWARD policy, nor override chains owned by Docker, UFW, firewalld, or other
managers.
