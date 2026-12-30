# Issue #55 conflict-analysis fixtures

Three kinds of fixture live here:

- `captured/`: **real captures** of the KVM suite's host shapes (see below),
  copied unchanged from the evidence of KVM run 47245246082 on candidate
  `af6fb0c` with the `issue55-capture-` prefix stripped.
- The files in this directory: **synthesized** by
  [`synthesize.py`](synthesize.py) (`python3 -I -B synthesize.py`,
  deterministic). None was produced by reading a firewall or running `nft`
  or `iptables`.

Planner and Apply-validation tests over both are in
`../../conflict_fixtures.rs` (synthesized) and
`../../conflict_fixtures/captured.rs` (captured: the allows the KVM scenarios
proved, with the same outcomes and refusal texts, using the captured
addresses as the host's local sources).

## Real captures (`captured/`)

Provenance: KVM run 47245246082 (all six suites passed), candidate commit
`af6fb0c`, Ubuntu 24.04 guest. The files themselves record nft 1.0.9 (the
`metainfo` of every listing) and `iptables-save`/`ip6tables-save` v1.8.10,
nf_tables variant (`-save-versions.txt`). The kernel, Docker, UFW and
firewalld versions are not recorded in these files; the run's evidence
archive holds them (`docker-native-info.txt` records the Docker server
version). The guest address is 10.0.2.15 and the SSH peer, the source of
every KVM allow, the QEMU user-network gateway 10.0.2.2.

| Shape | Host state when captured | KVM scenarios |
| --- | --- | --- |
| `docker-iptables-published` | Docker in iptables mode, container 172.17.0.2 publishing 18081 to 8080; the forward harness's `mfw-host` veth (198.18.51.1, 2001:db8:51::1, `tests/integration/kvm/lib/docker-forward.sh`) | `issue55_docker_published_allow_applies`, `issue55_docker_published_port_allow_refused` |
| `docker-nftables-published` | Docker in native nftables mode with the same publication; the iptables-nft `ip`/`ip6` `filter` and `nat` tables Docker's iptables mode left behind | capture only (Issue #51 stage) |
| `foreign-input-drop` | `docker-iptables-published` plus a foreign `inet issue55_foreign` input chain dropping tcp/65436 | `issue55_foreign_drop_refuses_allow` |
| `ufw-with-docker-iptables` | UFW enabled (`allow 22/tcp`) over iptables-nft with Docker's rules, firewalld stopped for this phase (re-captured in run 47250152268 at `00ff24b`; the run 47245246082 capture also held firewalld's table) | `issue55_ufw_permitted_allow_applies`, `issue55_ufw_dropped_allow_refused` |
| `firewalld-with-docker-iptables` | firewalld 2.x layout (`filter_INPUT_POLICIES`, `filter_IN_public_allow`, ...), zone `public` with `ssh`, Docker's iptables rules; UFW disabled, its empty iptables-nft chains still hooked | `issue55_firewalld_permitted_allow_applies`, `issue55_firewalld_dropped_allow_refused` |
| `legacy-active` | iptables-legacy `filter` registered with the scenario's drop on tcp/65499 (`-iptables-legacy-save-v4.txt`), Docker's iptables-nft rules (no container) | `legacy_readable_nonconflicting_apply` |

Each shape has `-ruleset.json` (`nft --json list ruleset`), the
`-iptables-save-v4.txt` / `-ip6tables-save-v6.txt` dumps (`-c`),
`-save-versions.txt`, `-legacy-tables-v4.txt` / `-v6.txt`
(`/proc/net/ip*_tables_names`), and `-addresses.json` (`ip -j address`).
ManyFW's own `inet manyfw` table is in every listing; the analysis skips it.

## Reduced capture (`tailscale-docker-*`)

Reduced and sanitized from the listing and dumps of a real Ubuntu 26.04 host
(iptables 1.8.11 nf_tables, nft 1.1.6) running Tailscale in iptables mode and
Docker 29 with its iptables backend. Every rule shape is the host's; the
rules were cut to the minimum (three Docker bridges, three publications, one
of them of a container on two networks, the third bridge carrying only the
per-network rules) and
every name, address and counter was replaced: documentation addresses for the
uplink, made-up tailnet and container addresses and bridge names, and invented
service ports (8201 to 8203; Tailscale's own 41641 is kept). The
`-addresses.json` file is written to match them, not captured. The tests are
in `../../tailscale_tests.rs`, and the packet-mark ones in
`manyfw-linux`'s `nat_correlation`.

## Synthesized fixtures

| Fixture | Host it models | Shape source | Captured counterpart |
| --- | --- | --- | --- |
| `docker-nftables-published-ruleset.json` | Docker in native nftables mode, default bridge `docker0` with IPv6 (`fd00:dead:beef::/64`), container 172.17.0.2 publishing 8080 to 80 | moby `nftabler` golden | `docker-nftables-published` matches it rule for rule for IPv4 (ports aside); the real host had no IPv6 bridge, so the synthesized one still covers that |
| `ufw-*` | UFW over iptables-nft: `default deny incoming`, `allow 22/tcp`, `deny 3306/tcp` | ufw 0.36 `before.rules`, `after.rules`, `before6.rules` (abridged for IPv6) | none without firewalld; covers the UFW-only shape and an explicit deny |
| `ufw-docker-*` | UFW and Docker (iptables mode) with a published port | both of the above | `ufw-with-docker-iptables` has no published port |
| `firewalld-ruleset.json` | firewalld nftables backend, zone `public` on eth0 (ssh, dhcpv6-client), IPv6 reverse-path filter | firewalld `src/firewall/core/nftables.py` (main branch; the `*_dispatch`/`*_to_HOST` layout) | none; the captured host runs the 2.x policy layout |
| `firewalld-docker-*` | firewalld plus Docker in iptables mode and its `docker` zone (target ACCEPT) | both of the above | `firewalld-with-docker-iptables`, other firewalld layout |
| `legacy-active-*` | iptables-legacy active, no nftables state: the KVM legacy scenario's drop on 65499 and a fail2ban-style `f2b-sshd` user chain | the KVM `legacy_readable_nonconflicting_apply` rule; fail2ban's iptables action | `legacy-active` (drop only, no user chain) |

The synthesized `docker-iptables-published-*` files were removed: the
capture of that shape is identical rule for rule apart from the published
ports, and its tests now run on the capture.

`*-iptables-save-v4.txt` and `*-ip6tables-save-v6.txt` are what
`iptables-save -c` of the nf_tables frontend prints for the same tables; the
analysis takes xtables parameters from them when they correlate with the nft
listing. `synthesize.py` renders iptables-nft rules as the captures show
iptables-nft 1.8.10 and nft 1.0.9 list them: `-p` is `ip protocol` in an ip
table and `meta l4proto` in an ip6 table, and is left out before a
`-m tcp`/`-m udp` port match; `-m limit` is a native `limit` statement;
conntrack state flags use the `in` operator. Earlier versions wrote
`meta l4proto` before every port match and `xt limit`, a shape iptables-nft
never lists.

To add a capture, copy the KVM evidence files into `captured/` without the
`issue55-capture-` prefix, record the run and candidate here, and add the
shape's KVM allows to `captured.rs`. Keep a synthesized fixture only if it
covers a shape the captures do not.
