# Issue #4 — Host listeners, routes, and network-zone discovery

## Problem Statement

ManyFW cannot currently observe the Linux host's interfaces, addresses,
listeners, and routes. Without this context, audit cannot distinguish loopback,
wildcard, interface-specific, IPv4, IPv6, TCP, UDP, or Tailscale observations,
and cannot explain which facts remain unknown.

## Solution

Add a read-only Host Discovery adapter for the current network namespace.
Prefer structured kernel interfaces: Netlink for interfaces, addresses, and
routes; Socket Diagnostics for sockets; and dedicated procfs parsers as a
controlled alternative. Preserve per-dimension completeness, provenance,
source limitations, temporal inconsistencies, and unknown process ownership.

## User Stories

1. As an auditor, I want interface names and indices, so that observations can be tied to network zones.
2. As an auditor, I want interface administrative and operational state when available, so that `UP` is not confused with working connectivity.
3. As an auditor, I want IPv4 and IPv6 addresses with prefixes and scope, so that family-specific paths remain separate.
4. As an auditor, I want loopback, link-local, host, and global scope preserved, so that address scope is not overgeneralized.
5. As an auditor, I want TCP listeners and UDP bound sockets represented differently, so that transport semantics remain accurate.
6. As an auditor, I want wildcard IPv4 and IPv6 bindings kept distinct, so that dual-stack behavior is not invented.
7. As an operator, I want process and owner information when permissions allow it, so that missing ownership becomes a limitation rather than a missing listener.
8. As an auditor, I want routes with table, gateway, interface, metric, and type, so that local path context is explainable.
9. As an operator, I want policy routing limitations exposed, so that the main table is not presented as the whole Linux routing behavior.
10. As a Tailscale user, I want `tailscale0` detected by interface observation, so that the shared CGNAT range is not treated as proof of VPN membership.
11. As an operator, I want Tailscale absent, present, and partially observable states distinguished, so that interface existence is not treated as connectivity.
12. As a security reviewer, I want discovery restricted to the current network namespace, so that the adapter does not silently claim container namespace visibility.
13. As an operator, I want Netlink failures distinct from a legitimately empty result, so that unavailable data is not treated as absence.
14. As a test author, I want Netlink, procfs, socket diagnostics, clocks, and error conditions injectable at real I/O boundaries.
15. As an operator, I want no external `ip`, `ss`, `route`, or shell dependency in the MVP, so that one binary has controlled behavior.
16. As an audit consumer, I want each dimension to retain its own coverage and evidence, so that one failed source does not erase valid observations.

## Implementation Decisions

- Implement a small `HostDiscovery` boundary returning `HostNetworkObservation`.
- Use Netlink as the primary source for interfaces, addresses, routes, tables,
  and rules that are observable without mutating the host.
- Prefer Socket Diagnostics for TCP/UDP socket observations and use dedicated
  `/proc/net/tcp*` and `/proc/net/udp*` parsers as explicitly identified
  alternatives.
- Procfs listener fallback reports TCP `LISTEN` rows and unconnected UDP bound
  rows only; other UDP states are not presented as listeners.
- Procfs address and route fallbacks retain valid records but mark their own
  dimension partial when an optional family file is unavailable or any row is
  malformed; an empty fallback result must not imply complete coverage after
  a source could not be read or parsed.
- IPv4 addresses recovered from `fib_trie` retain their reported prefix and
  scope, but explicitly mark interface association unavailable because that
  source does not identify an interface. Procfs route fallbacks always expose
  incomplete policy-routing coverage rather than presenting these tables as
  the complete Linux routing policy.
- Do not execute external commands in the MVP. No shell, `ip`, `ss`, `route`,
  or `netstat` fallback is part of this issue.
- Keep `NetworkInterface`, `InterfaceAddress`, `SocketListener`,
  `NetworkRoute`, and `TailscaleObservation` as distinct typed records.
- Capture current network namespace scope explicitly. Do not inspect other
  namespaces automatically.
- Preserve source provenance and collection intervals for every dimension.
- Use `Complete`, `Partial`, `Unknown`, and `Unavailable` independently for
  interfaces, addresses, listeners, routes, and Tailscale.
- Treat absent Tailscale as an observation, while failure to enumerate
  interfaces remains unavailable/unknown.
- Never infer public accessibility from global address scope, route existence,
  interface state, or listener binding.
- Preserve divergent source results and mark `InconsistentSnapshot`; do not
  overwrite one source silently.
- Normalize deterministic order: interfaces by index/name; addresses by
  family/interface/address/prefix; listeners by protocol/family/address/port;
  routes by family/destination/prefix/table/metric.

## Non-local bind

The host observation also records `net.ipv4.ip_nonlocal_bind` and
`net.ipv6.ip_nonlocal_bind` (`nonlocal_bind`: each a value read, the read
error, or not observed), read-only from `/proc/sys/net`, so plan-time local
sources apply Apply's per-family rule: only a family whose sysctl reads `0`
has known local sources (issue #63). The field is optional in snapshots:
older snapshots and injected sources read as not observed, which leaves both
families' plan-time local sources unknown (fail closed), and a not-observed
field is not written.

## Route record completeness

*Owner decision, 2026-12-04 (issue #55 follow-up).* A route record is
`NetworkRoute`: family, destination and prefix, gateway, output interface,
table, metric and type. Before this decision every rtnetlink attribute
outside those fields marked the routes dimension partial. Every real Linux
dump carries some (an IPv4 route's preferred source, an IPv6 route's
preference and cache information), so the dimension was always partial and
the planner's completeness gate blocked every plan built from a real host.
An attribute is now ignored only when no consumer's decision depends on it.

Consumers of the routes dimension and the fields they use:

- **Planner completeness gate** (`backend::plan`): only the dimension's
  completeness, outcome and limitations. Incomplete routes block every plan
  except a verified Docker NAT FORWARD drop, which never uses routes.
- **Plan-time local sources** (`paths::plan_local_sources`, issues #55 and
  #63): the family, type, table, destination and prefix of each record;
  `local`, `anycast` and unclassified (`Other`) routes in any table are
  local sources, and a family with a malformed route record (a destination
  of the other family, or a prefix too long for it) or without a local-table
  route has unknown local sources. Apply reads its own local sources with a dedicated reader and
  the same per-family rule.
- **Snapshot correlation** (`snapshot::correlate_endpoint`): destination and
  prefix (whether a route contains a published host address), type, and the
  dimension's certainty; it creates `Potential` or `Unknown` edges, never a
  reachability verdict, and only a `unicast` or `local` route may be
  `Potential` (issue #63; a stored snapshot is normalized to this rule when
  read). The edge shows gateway, interface, table, metric and type. Audit
  counts an edge to a route that cannot deliver as unknown only when no
  other edge confirms the endpoint.
- **Audit coverage, Explain intervals, and CLI output**: completeness,
  limitations and interval; the CLI prints every record field and prints a
  record without a gateway as `direct`.

No consumer chooses a route for a packet, so none ranks routes or follows
next hops. Ignored attributes, each with why no decision above depends on
it:

- **Preferred source (`RTA_PREFSRC`)**: picks which of this host's own
  addresses locally generated traffic uses. Destination, table, type,
  gateway and interface are unchanged; the address is always one of the
  host's, and every consumer that reasons about sources uses all of them.
- **Router preference (`RTA_PREF`)**: ranks IPv6 routes to the same
  destination learned from different routers. Each route is still a record
  with its own gateway; no consumer ranks routes.
- **Cache information (`RTA_CACHEINFO`) and expiry (`RTA_EXPIRES`)**: use
  counters and remaining lifetime. The route is in the table when observed;
  its later expiry is a later change, like any change after a snapshot.
- **Metrics (`RTA_METRICS`)**: MTU, hop limit and TCP parameters for traffic
  on the route. They change how packets are sent, not which route or path
  is chosen.

Still partial (the record is kept and the dimension marked partial), since a
record cannot state the path and the CLI would show it as `direct` or
misplace it: multipath next hops (`RTA_MULTIPATH`), a next-hop object
whose next hop the record does not state (`RTA_NH_ID` without `RTA_OIF`, see
[below](#next-hop-objects-after-the-second-hosted-run-2026-12-24)), a gateway of another family (`RTA_VIA`), lightweight-tunnel
encapsulation, MPLS destinations, a source prefix (`RTA_SRC` or a non-zero
source prefix length), a TOS selector, route-get selectors (input
interface, mark, UID, ports, protocol, flow label), realms,
multicast-forwarding statistics, an output interface index 0, an unreadable
gateway, and every attribute this reader does not know.

Route types `unicast`, `local`, `broadcast`, `anycast`, `multicast`,
`blackhole`, `unreachable`, `prohibit` and `throw` are classified; `unspec`,
`nat`, `xresolve` and unknown types stay `Other` and mark the dimension
partial. The table is a record field, so a route in a policy-routing table
(Tailscale's table 52) is complete. The policy-routing rules that select
tables are not observed: every routes dimension states
`PolicyRoutingIncomplete`, and no consumer derives a packet path from
routes.

A partial dimension says why. Each route the record cannot state is named
(destination, table, type, family, and the attribute by `rtnetlink.h` name and
number, the TOS, the source prefix, the gateway, the output interface or the
route type), as are a failed or interrupted dump and a record whose interface
the interface source lacks. `discover` prints these as host notes, and the
planner's `host <dimension> observation is incomplete or unavailable` refusal
carries the limitation kinds and the same text (at most about 1 KiB; eight
records per dump).

An rtnetlink message that cannot be decoded fails its dump. The adapter reads
dumps off its own socket for this: netlink-proto logs and drops such a message
and still completes the dump, so a lost route, address or link would read as
complete.

### Review after the first hosted run (2026-12-24)

The first hosted `vps-host` run refused a Debian 13 host for partial routes
without saying why. The allow-list was reviewed against what current kernels put
on the routes of an IPv4 or IPv6 dump, from knowledge of the kernel's rtnetlink
code, not checked against a source tree or a Debian kernel. Ordinary unicast,
local, broadcast, anycast and multicast routes carry only the destination,
table, priority, preferred source, gateway, output interface, metrics and, for
IPv6, preference and cache information: all represented or ignored above.
**Nothing was added.** The cause on that host is for the next run to name.

| Attribute | Decision: partial because |
| --- | --- |
| `RTA_MULTIPATH`, `RTA_NH_ID` | the gateways, interfaces or a blackhole are outside the record (`RTA_NH_ID`: see below) |
| `RTA_VIA` | the gateway is of another family |
| `RTA_ENCAP`, `RTA_ENCAP_TYPE` | encapsulation can make this host consume or rewrite a packet of a route that is not `local` (seg6local, ILA); the live local-delivery reads also leave such a prefix unresolved ([security model](../SECURITY.md)) |
| `RTA_NEWDST` | it rewrites the destination label |
| `RTA_SRC`, `RTA_IIF`, `RTA_MARK`, `RTA_UID`, `RTA_IP_PROTO`, `RTA_SPORT`, `RTA_DPORT`, `RTA_FLOWLABEL` | selectors, or a route lookup's echo of its request; not on a dumped route |
| `RTA_FLOW` (realm) | a classification tag that does not change delivery, but never on a route unless configured, and foreign rules can match it |
| `RTA_TTL_PROPAGATE`, `RTA_MFC_STATS`, `RTA_PAD` | MPLS, multicast forwarding and padding: not on these dumps |
| anything else | unknown |

### Next-hop objects, after the second hosted run (2026-12-24)

`RTA_NH_ID` no longer marks a route partial by itself when the record states
its next hop (`RTA_OIF` with a non-zero index), or when the route type is
`blackhole`, `unreachable`, `prohibit` or `throw`, which need none. The
record's other attributes are judged as on any route, so `RTA_MULTIPATH` (a
group), `RTA_VIA` and `RTA_ENCAP*` stay partial. `NetworkRoute` does not carry
the ID and no consumer reads it. See
[ADR-0007](../adr/0007-host-enforcement.md).

## Testing Decisions

- The primary seam is `HostDiscovery::collect` with injected source boundaries.
- Fixture tests cover active/inactive/removed interfaces, IPv4/IPv6, loopback,
  link-local, wildcard, specific addresses, TCP LISTEN, UDP bound sockets,
  unknown dual-stack behavior, missing process permissions, gateways, connected
  routes, multiple routing tables, Tailscale states, and namespace scope.
- Procfs parser tests cover malformed rows, unsupported formats, duplicate
  entries, invalid addresses, and partial files.
- Failure tests cover Netlink unavailable, Socket Diagnostics unavailable,
  procfs unavailable, permission errors, interrupted reads, and source
  divergence.
- Linux namespace integration tests are disposable. Fixture setup may change
  interface/address state only inside the test container's isolated network
  namespace; the ManyFW collector remains read-only, and the test does not alter
  the development host firewall or routing configuration.
- `bash tests/integration/namespace/host-discovery.sh` first runs the collector in a disposable Docker
  network namespace with `--network none`, no Docker socket, and no capabilities.
  A second disposable `--network none` container grants only `NET_ADMIN` to the
  fixture setup, toggles loopback state, and adds documentation-only IPv4/IPv6
  addresses before collecting again. A statically linked host BusyBox `ip`
  applet performs the namespace-local setup. The script uses only an
  already-cached image selected by `MANYFW_HOST_TEST_IMAGE`; it never pulls an
  image implicitly. Missing Docker/image/helper support is reported as
  `NotApplicable` (exit 77), not a passing integration assertion.
- Determinism tests vary source ordering and collection timing metadata while
  asserting stable normalized records and explicit temporal limitations.

## Out of Scope

- Discovery of other network namespaces.
- Firewall, nftables, iptables, UFW, firewalld, or Docker rule inspection.
- Tailscale peer authentication or local daemon API integration.
- Route or listener mutation.
- External command fallbacks.
- Reachability probes or internet connectivity claims.

## Further Notes

Host discovery supplies facts to the shared `ObservationSnapshot`. A listener
or route is not itself an audit verdict. The current namespace boundary and
kernel visibility limitations must remain visible to Audit and Explain.
