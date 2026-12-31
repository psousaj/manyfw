# ManyFW

**Policy-first firewall coordination for Linux, containers and private networks.**

ManyFW gives you one declarative policy, tells you what your host actually
exposes and why (`audit`, `explain`), and is designed to coexist with Docker,
UFW and firewalld instead of overwriting their rules.

> **Status.** The latest release,
> [v0.7.0](https://github.com/psousaj/manyfw/releases/tag/v0.7.0), runs the
> opt-in **experimental** Apply (`--experimental`) on real hosts such as a VPS:
> a RouterOS-style policy (schema v2: INPUT, FORWARD, OUTPUT, IPv4 NAT,
> `docker:` sources) planned from the live host in one step
> (`plan -f manyfw.toml --observe`, `apply -f manyfw.toml`), behind a
> confirmation deadline with automatic rollback; the rest of ManyFW is
> read-only (v0.3.0 and earlier never change firewall rules; v0.4.0 restricted
> Apply to marked disposable QEMU/KVM guests). It is experimental software: read [Experimental Apply](#experimental-apply)
> and the [security model](docs/SECURITY.md) before using it on a host you care
> about.
>
> **New in v0.7.0:** rules that state intent (`host:published`, `docker:*`), so
> a new Docker network, service, redeploy or reboot needs no new plan or Apply.
> Coming from v0.6.1, plan, Apply and confirm once: until then the boot restore
> refuses the old record.
>
> **New in v0.6.1:** plans on hosts with Tailscale and Docker (iptables 1.8.11,
> containers on several networks or on the host's network); see the
> [known limits](docs/adr/0007-host-enforcement.md#2026-12-30-tailscale-and-docker-hosts).
>
> **New in v0.6.0:** `enable`, `disable` and `status`, restoring the confirmed
> policy at boot, checks against locking yourself out, and Apply beside UFW,
> firewalld and fail2ban. Tested in disposable KVM guests only, not on a real
> VPS. Coming from v0.5.0, follow the [upgrade steps](docs/SECURITY.md#upgrading-from-v050)
> before the first reboot.

## A policy

```toml
version = 1
default_action = "deny"

[zones.lan]
interfaces = ["eth0", "enp*"]
subnets = ["192.168.10.0/24"]

[zones.tailscale]
interfaces = ["tailscale0"]

[[rules]]
id = "postgres-tailscale"
source = "zone:tailscale"
destination = "docker:homelab/postgres"
ports = [5432]
protocol = "tcp"
action = "allow"
priority = 100
```

Services are named by stable identity (`docker:<project>/<service>`), not by
container IP. The full schema is in the
[specification](docs/SPECIFICATION.md); more examples are in
[`examples/`](examples/).

## Install

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/psousaj/manyfw/main/scripts/install.sh | bash
```

This installs the latest release **once**, root-owned, in `/usr/bin`, the way
other firewall tools are installed. Read-only commands then run as any user,
and privileged ones as `sudo manyfw <command>`. The installer runs as your
user: it detects the architecture (x86_64, aarch64) and libc (GNU, musl),
verifies the published SHA-256 checksum and the binary version, and only then
uses `sudo`, once, to copy the binary and to check which `manyfw` root
resolves (it warns if an older copy shadows the new one). It only replaces a
previous ManyFW binary. Review the script before piping it to a shell.

```sh
bash scripts/install.sh 0.7.0                  # a specific release
bash scripts/install.sh --uninstall            # remove only the binary
bash scripts/install.sh --user                 # ~/.local/bin, no sudo
bash scripts/install.sh --dir "$HOME/bin"      # another directory, no sudo
```

`--user` and `--dir` never use `sudo` and are enough for the read-only
commands. `sudo manyfw` does not search those directories, and root must never
execute a binary your user can replace, so the privileged experimental
commands need the default system install. The checksum detects corruption,
not a compromised release; artifact signing is on the
[roadmap](docs/ROADMAP.md). Requirements: `curl`, `tar`, `sha256sum`, and
`ldd` (not needed on Alpine).

## Quick start

```sh
manyfw check -f manyfw.toml                      # validate the policy
manyfw plan -f manyfw.toml                       # summarize it
manyfw discover -o snapshot.json                 # observe Docker and the host (read-only)
manyfw audit -f manyfw.toml -s snapshot.json     # policy vs. what was observed
manyfw explain homelab/postgres -f manyfw.toml -s snapshot.json
```

- `discover` reads the local Docker Engine socket and host network state in
  the current namespace. It never reads or writes firewall rules.
- `audit` and `explain` analyze a saved snapshot; they do no live collection.
- Human output is the default; `audit` and `explain` accept `--format json`,
  and `--color never` disables styling. Every command has `--help`.

These reports describe **observed** state with explicit unknowns. They are
not proof of external reachability, which also depends on IPv6, forwarding
paths, upstream security groups and other firewall managers.

## Experimental Apply

Available since v0.4.0; on real hosts since v0.5.0. This section describes
v0.7.0. It is opt-in
(`--experimental`) and refuses to run unless all of these hold:

- root. ManyFW never elevates itself: run `sudo manyfw …` using the root-owned copy from the
  default install. Apply and confirm refuse to run as root from a binary
  other users could replace, such as one in `~/.local/bin`;
- an active recovery supervisor (systemd or OpenRC units in
  [`packaging/`](packaging/), which run `/usr/bin/manyfw`);
- `nft` 1.0.9 or newer on Linux 5.10 or newer.

What it does:

- writes **only** ManyFW's own `inet manyfw` nftables table; it never edits,
  flushes or reorders rules owned by Docker, UFW, firewalld or anything else;
- nftables is the only write backend; iptables rules, including
  iptables-legacy, are observed for conflicts and never written;
- a block is final. An allow is only as good as the other managers let it be:
  if a foreign rule drops (or might drop) the traffic, the whole plan is
  refused and the report names the rule to fix;
- every change needs confirmation within a deadline, otherwise an independent
  supervisor rolls it back (also after a crash, lost SSH, or a reboot while the
  change is still unconfirmed). Confirmation must come from a **new connection**
  or the console (see below); a confirmed policy is restored at boot only after
  `sudo manyfw enable` (below).

```sh
manyfw plan --input planner-input.json --bind > bundle.json  # review this
sudo manyfw apply -f bundle.json --experimental --dry-run    # would it apply now?
sudo manyfw apply -f bundle.json --experimental              # prints a one-time token
sudo manyfw confirm <transaction-id>                         # token on stdin
```

On a real host the product observes the host itself, so a policy file needs no
planner input (ManyFW writes only its own `inet manyfw` table).

**Beside UFW, firewalld or another INPUT filter** (any nftables INPUT base
chain, iptables-nft's included), a `version = 2` policy applies only if ManyFW
can read the whole foreign ruleset and prove every allow past it
([preconditions](docs/SPECIFICATION.md#cli-contract)); otherwise the plan is
blocked and nothing is changed. The other manager's rules stay: both apply, and
a ManyFW deny default closes ports that manager allows (a port it redirects to
an allowed one stays reachable; the plan warns). On a default UFW or firewalld
host IPv6 allows are refused. **A later change of the other manager's rules is
not watched**: run `manyfw status` after changing it. With fail2ban, an allow
restricted to addresses that are not banned keeps applying during a ban; one that
covers a banned address (such as SSH from anywhere) makes `status` report a
conflict and `apply` refuse until the ban ends, as a new deny does. A ban or unban
while a change waits for `confirm`, a jail's first one included, rolls it back
only if it reaches an allow or changes more than what is dropped or rejected.
A ban that adds a rule through firewalld, the first ban of an `ipset`-based
action, and an `iptables` extension other than `multiport` still roll it back.
At boot, the restore works beside such a drop with a warning, and still refuses
the whole policy for a change it cannot read or that could divert traffic. This support
has KVM guest evidence ([run 51796052408](docs/TEST-MATRIX.md#run-51796052408-3921427-passed)),
none from a real host, and one source-review audit, whose repairs are not
re-audited; the boot exception and the reading of named sets (as fail2ban's) had
several source reviews, and the small fixes after the last are not re-reviewed:

```sh
sudo manyfw plan -f manyfw.toml --observe --experimental --bind > bundle.json  # read-only; review this
sudo manyfw apply -f manyfw.toml --experimental --dry-run       # observe, plan, check; changes nothing
sudo manyfw apply -f manyfw.toml --experimental                 # shows the review, then a one-time token
sudo manyfw confirm <transaction-id>                            # token on stdin, within the deadline
```

A deny default closes INPUT for IPv4 **and** IPv6, whatever the families of your
rules: an IPv4-only policy cuts IPv6 too. If you reach the host over IPv6, add
an IPv6 rule for SSH first (for example `source = "cidr:2001:db8::/32"`,
`destination = "host:self"`, `ports = [22]`); `plan --observe` and Apply warn
when the policy has no IPv6 INPUT allow and the host has IPv6 addresses.

On a Docker host, state intent rather than containers: `destination =
"host:published"` admits a source to host ports whoever serves them (a
container published today or added later), and `source = "docker:*"` lets any
container reach this host's ports. `source = "any"` with `destination =
"host:published"` and listed ports (`[80, 443]`) makes those ports public,
whoever serves them. None needs a re-apply when containers or networks
change; see
[published ports](docs/SPECIFICATION.md#published-ports-and-docker-lifecycle-hostpublished-docker)
for what they admit and what still needs one.
[`examples/manyfw-published.toml`](examples/manyfw-published.toml) is such a
policy.

Install the services first with `sudo manyfw enable` (it installs the systemd or
OpenRC units of [`packaging/`](packaging/) built into the binary; Apply refuses
without the recovery supervisor), keep a second way in
(console access) when you change a remote host, and confirm within the
deadline (`-t`, default 60 s, at most 300 s): an unconfirmed change rolls back
on its own (deadline, crash, lost SSH, or a reboot while it is pending).

**Confirm from a NEW connection** opened after Apply, for example
`ssh -o ControlPath=none -o ControlMaster=no <host>`, and only if it works.
`confirm` refuses a connection that was already open when the change was applied
(the session that ran Apply, an SSH ControlMaster): a session the new rules cut
may survive on its established connection (under schema v1 an explicit deny
stalls it too). On the physical or serial console use
`manyfw confirm <transaction-id> --console` (from a root login, not through a
pseudo-terminal such as tmux or `sudo`'s `use_pty`, which is the default of
sudo-rs, for example on Ubuntu 26.04). Tailscale SSH is not recognised as a new
connection: use OpenSSH (over the tailnet or not) or the console. If the new
connection fails, do not confirm: the change rolls back at the deadline.

Before changing anything, Apply and `--dry-run` also simulate a new connection
like the one you are on against the planned rules, and refuse a plan that would
cut it or whose effect is unknown; `--allow-management-change` skips that check
only. A connection from this host itself (loopback or one of its own addresses:
`ssh localhost`, a tunnel agent, a forward over an old connection) proves nothing
about the remote path: it cannot confirm. **If you reach SSH only through a
tunnel agent on the host, confirm at the console** with `--console`, after
applying with `--allow-management-change`. A relay with an address of its own (a
container, a jump host) is not detected. These checks are tested on injected
data and in disposable KVM guests ([KVM run 51643647738](docs/TEST-MATRIX.md#run-51643647738-c95d87d-passed) on
`c95d87d`), not on a real host: see the
[security model](docs/SECURITY.md#remote-management-lockout-protection).

**Surviving a reboot needs `sudo manyfw enable`.** It installs ManyFW's units,
enables and starts `manyfw-recovery` and, when the confirmed policy has
`docker:` sources, `manyfw-docker-sync`, and enables `manyfw-restore` for the
next boot without starting it, so `enable` never loads a stored policy into the
running host. Run it again after confirming a `docker:` policy and after
upgrading. It exits 1 with `enabled_restore_blocked` when its storage already
shows that the next boot's restore will refuse (confirmation order unknown,
other recovery semantics, a damaged record or artifact, a bad recovery arm):
`restore_blocker` names the cause and the remedy, and `status` reports it too.
Under systemd `enable` also computes the next boot with `systemd-analyze
verify`. It exits 1 with `restore_ordering_cycle` when an ordering cycle
involves the restore or the recovery supervisor (systemd breaks such a cycle at
boot by deleting a job of its choosing, which may be theirs, the SSH server's or
the network's: with any ordering cycle, ManyFW's or not, fix it or have console
access before rebooting), and with
`restore_job_dropped` when systemd drops one of their jobs for another reason.
A boot transaction that lacks either unit is only a note. The check is advisory
and can miss, so run `sudo manyfw status` after a reboot.
At boot, before the network is configured,
`manyfw-restore` recreates `inet manyfw` from the latest confirmed transaction,
or refuses and leaves the host as it found it (then ManyFW does not protect it:
check `sudo manyfw status`). Where firewalld runs under systemd, the restore
first waits up to 30 seconds for it to report its rules loaded, and refuses if
it does not; under OpenRC it does not wait. With `docker:` sources, docker-sync fills the sets
again after a reboot when it can prove each Docker network is the planned one
(same ID, driver, bridge, subnets and gateways, even with a new interface
index). If it cannot, for example because a network was recreated, `status` says
`docker_source_replan_required` and the traffic allowed only from those
containers is denied until you plan and apply again ([what is
proven](docs/SECURITY.md#docker-source-bridges-after-a-reboot)). A transaction
confirmed by an earlier build needs that once. Without `enable`, re-apply after every
boot. The
evidence for this boot path is from disposable KVM guests only
([KVM run 51643647738](docs/TEST-MATRIX.md#run-51643647738-c95d87d-passed) on `c95d87d`: Ubuntu 24.04, Debian 13 and Alpine), none
from a real host.

`sudo manyfw status` (read-only) reports the confirmed plan, a pending
transaction, the last boot restore, docker-sync health, the host addresses the
NAT entries froze, whether Apply would still admit the confirmed plan, and
Docker publication drift; it exits 0 only when all of it is healthy.
`sudo manyfw disable` stops and removes ManyFW's services and deletes only
`inet manyfw`, which opens the host to whatever the other managers allow. Run it
before uninstalling the binary.

The IPv6 baseline of a deny default accepts established/related, loopback,
ICMPv6 neighbour discovery and DHCPv6 server replies (link-local source, UDP
547 to 546), so a host that takes its address by DHCPv6 keeps it.

With Docker, also run
the `manyfw-docker-sync` service (it keeps `docker:` sources current; it only
ever creates timed elements). `plan --observe` needs `--experimental` because
its capability probe runs `nft --check`, which can load kernel modules.
This is experimental: it is the lockout protection, not a guarantee, and
nothing here proves reachability or protects the host from what ManyFW does not
model (see the [security model](docs/SECURITY.md)).

`--bind` ties the bundle to the ManyFW state you reviewed; Apply refuses it if
that state changed. `manyfw recover --rollback <id>` retries a rollback after
you fix what blocked it.

Current limits:

- host INPUT rules, FORWARD rules (drops and allows) for published Docker
  ports and routed traffic, OUTPUT rules, and NAT (schema v2: redirect, dnat,
  masquerade) where the policy schema says so; a deny default closes INPUT and
  FORWARD for both address families. FORWARD drops of a published port match the
  publication, so they keep working when the container is recreated or gets a new
  address; `manyfw forward-check` reports when the publication itself moves or
  disappears, and then you re-plan. The [specification](docs/SPECIFICATION.md)
  lists what each rule can express and what is refused;
- boot restore has reboot evidence from KVM guests only, none from a real host,
  and `manyfw-restore` runs before
  the network and Docker are up, so it does not re-check addresses, routes or
  Docker; `manyfw status` does;
- no interface gets its own validation: Tailscale, WireGuard, veth or any
  other interface is treated like the rest, and its manager's rules like any
  other foreign rules; there is no interface-specific support claim;
- the conflict check that refuses an allow a foreign rule could defeat
  follows the allow through foreign chains, NAT, and locally generated
  traffic, and admits allows UFW, firewalld, or Docker also permit, but it
  still refuses some allows that would work: every IPv6 allow on a default
  UFW or firewalld host, allows behind matches it cannot decide, allows
  from
  a source a local NAT rule rewrites. It assumes one traversal of the hooks
  and local delivery through the local routing table (no VRF or re-injected
  traffic), and by owner decision `invalid`/`untracked` TCP and UDP packets,
  and locally generated traffic from a source this host does not hold, are
  outside an allow's traffic ([spec](docs/specs/nftables-by-default.md#conflict-analysis-path-model-and-decisions-issue-55),
  [#55](https://github.com/psousaj/manyfw/issues/55));
- on a real host `plan -f POLICY --observe --experimental` builds the plan from
  the observed host (a planner-input file is still how the offline `plan
  --input` and the integration harness work);
- upgrade only with no pending transaction: Apply refuses a recovery worker
  of another build. A pending v0.5.0 transaction cannot be confirmed by this
  build (it has no connection snapshot) and is rolled back automatically. One
  recorded under other recovery semantics (builds before v0.5.0) is not rolled
  back automatically (`manyfw recover --rollback <id>` still works);
- upgrading from v0.5.0, which recorded no confirmation order: upgrade, then
  `sudo manyfw enable` (exit 1 with `enabled_restore_blocked` is expected after
  two or more confirmations; the services are installed), `sudo manyfw apply`
  the policy, `sudo manyfw confirm` it from a new connection, check that
  `sudo manyfw status` is healthy, and only then reboot. Skipping the Apply can
  leave the host without its policy after the reboot.

The reasoning and evidence are in
[ADR-0005](docs/adr/0005-scoped-experimental-nftables-apply.md),
[ADR-0006](docs/adr/0006-nftables-only-enforcement-backend.md) and the
[security model](docs/SECURITY.md).

## Development

Rust workspace with one CLI binary (`manyfw`) and independently testable
libraries. The minimum supported Rust version is 1.85.

```sh
cargo build -p manyfw
bash scripts/verify.sh        # format, lint, tests, fixtures; offline
bash scripts/coverage.sh      # line coverage with cargo-llvm-cov
```

`verify.sh` needs no Docker, VM, root or network. Firewall-mutating tests only
run inside disposable KVM guests; see [integration tests](tests/integration/README.md)
and the [CI/CD policy](docs/CI-CD.md). Never run them against a development
host.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security and rollback](docs/SECURITY.md)
- [CLI and policy specification](docs/SPECIFICATION.md)
- [Explain JSON artifact](docs/EXPLAIN.md)
- [Roadmap and release gates](docs/ROADMAP.md)
- [Contributing](CONTRIBUTING.md)

## Why a new project?

Firewall ownership is fragmented between container runtimes, host firewall
tools and overlays. ManyFW's objective is to **observe first and coordinate
carefully**: explain what is exposed, state what it cannot know, and change
only what it owns.

License: Apache-2.0.
