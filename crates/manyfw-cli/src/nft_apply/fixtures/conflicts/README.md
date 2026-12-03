# Issue #55 conflict-analysis fixtures

Every file here is **synthesized** by [`synthesize.py`](synthesize.py)
(`python3 -I -B synthesize.py`, deterministic). None was captured from a
firewall, and none was produced by running `nft` or `iptables`.

| Fixture | Host it models | Shape source |
| --- | --- | --- |
| `docker-iptables-published-*` | Docker in iptables mode, default bridge `docker0`, container 172.17.0.2 publishing 8080 to 80 | moby `iptabler` golden (`gwm=nat`, `icc`, `masq`, no hairpin); nft JSON shapes from the real capture `../docker-iptables-mode-ruleset.json` (Docker 29.10.1, KVM run 46974958800) |
| `docker-nftables-published-ruleset.json` | Docker in native nftables mode, same publication | moby `nftabler` golden |
| `ufw-*` | UFW over iptables-nft: `default deny incoming`, `allow 22/tcp`, `deny 3306/tcp` | ufw 0.36 `before.rules`, `after.rules`, `before6.rules` |
| `ufw-docker-*` | UFW and Docker (iptables mode) together | both of the above |
| `firewalld-ruleset.json` | firewalld nftables backend, zone `public` on eth0 (ssh, dhcpv6-client), IPv6 reverse-path filter | firewalld `src/firewall/core/nftables.py` (main) |
| `firewalld-docker-*` | firewalld plus Docker in iptables mode and its `docker` zone (target ACCEPT) | both of the above |
| `legacy-active-*` | iptables-legacy active, no nftables state: the KVM legacy scenario's drop on 65499 and a fail2ban-style `f2b-sshd` user chain | the KVM `legacy_readable_nonconflicting_apply` rule; fail2ban's iptables action |

`*-iptables-save-v4.txt` and `*-ip6tables-save-v6.txt` are what
`iptables-save -c` of the nf_tables frontend prints for the same tables; the
analysis takes xtables parameters from them when they correlate with the nft
listing. Replace a synthesized file with a real capture when one exists, and
record its provenance here.

## Real captures from the KVM suite

`tests/integration/kvm/suites/production-recovery.sh` saves real captures of
the same host shapes into its evidence directory as
`issue55-capture-<shape>-*` (the nft listing, the `iptables-save -c` /
`ip6tables-save -c` dumps and their `--version`, active legacy table names
and `*-legacy-save -c` dumps, and `ip -j address`). Shapes and file names are
listed in [`docs/TEST-MATRIX.md`](../../../../../../docs/TEST-MATRIX.md). To
turn one into a fixture, copy it here under the matching name (for example
`issue55-capture-ufw-with-docker-iptables-ruleset.json` becomes a
`ufw-docker-*` real capture), mark it **captured** with the run ID and
candidate commit in the table above, set the fixture's host addresses
(`local` in `conflict_fixtures.rs`) from `-addresses.json`, and keep the
synthesized file only if it covers a shape the capture does not.
