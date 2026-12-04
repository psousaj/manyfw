#!/usr/bin/env python3
"""Synthesizes the issue #55 conflict-analysis fixtures in this directory.

Every file written here is SYNTHESIZED, not captured: no firewall was read
or changed to produce it. Run from anywhere with `python3 -I -B synthesize.py`;
output is deterministic.

Sources (see README.md):
- iptables-nft JSON shapes follow the real captures in `captured/` (KVM run
  47245246082; iptables-nft 1.8.10, nft 1.0.9) and
  `../docker-iptables-mode-ruleset.json` (KVM run 46974958800):
  `-i/-o/-s/-d/-p/--dport` and `-m limit` are native expressions (`-p` left
  out before a port match), other extensions are `xt` objects naming only the
  extension, and every rule ends in a counter before its verdict.
- Docker rules: moby `daemon/libnetwork/drivers/bridge/internal/{iptabler,
  nftabler}/testdata` goldens (gwm=nat, icc=true, masq=true, hairpin=false),
  renamed to the default bridge `docker0`, 172.17.0.0/16, container
  172.17.0.2 publishing host 8080 to container 80.
- UFW rules: ufw 0.36 `before.rules`/`after.rules`/`user.rules` after
  `ufw default deny incoming`, `ufw allow 22/tcp`, `ufw deny 3306/tcp`.
- firewalld rules: `src/firewall/core/nftables.py` (main branch), default
  zone `public` on eth0 with services ssh and dhcpv6-client, IPv6_rpfilter
  yes, plus the `docker` zone (target ACCEPT) Docker adds on docker0.
"""

import json
import pathlib
import shlex

HERE = pathlib.Path(__file__).resolve().parent

XT_TABLE_HOOKS = {
    "filter": {"INPUT": ("input", 0), "FORWARD": ("forward", 0), "OUTPUT": ("output", 0)},
    "nat": {
        "PREROUTING": ("prerouting", -100),
        "INPUT": ("input", 100),
        "OUTPUT": ("output", -100),
        "POSTROUTING": ("postrouting", 100),
    },
    "raw": {"PREROUTING": ("prerouting", -300), "OUTPUT": ("output", -300)},
}
VERDICTS = {"ACCEPT": "accept", "DROP": "drop", "RETURN": "return"}


class Handles:
    def __init__(self):
        self.value = 0

    def next(self):
        self.value += 1
        return self.value


def address(value, family):
    if "/" in value:
        addr, length = value.split("/")
        full = 32 if family == "ip" else 128
        if int(length) == full:
            return addr
        return {"prefix": {"addr": addr, "len": int(length)}}
    return value


def match(left, right, negated=False, op="=="):
    return {"match": {"op": "!=" if negated else op, "left": left, "right": right}}


LIMIT_UNITS = {"sec": "second", "second": "second", "min": "minute", "minute": "minute",
               "hour": "hour", "day": "day"}


def iptables_nft_expressions(tokens, family, chains):
    """The nft JSON iptables-nft stores for one `-A` rule (after the chain),
    as iptables-nft 1.8.10 and nft 1.0.9 list it (KVM run 47245246082):
    `-p` is `ip protocol` in an ip table and `meta l4proto` in an ip6 table,
    and is left out before a `-m tcp`/`-m udp` port match, which implies it;
    `-m limit` is a native `limit` statement."""
    exprs = []
    protocol_index = None
    comment = None
    negate = False
    i = 0
    protocol = None
    target = None
    goto = False
    while i < len(tokens):
        token = tokens[i]
        if token == "!":
            negate = True
            i += 1
            continue
        value = tokens[i + 1] if i + 1 < len(tokens) else None
        if token in ("-s", "-d"):
            field = "saddr" if token == "-s" else "daddr"
            exprs.append(match({"payload": {"protocol": family, "field": field}},
                               address(value, family), negate))
            i += 2
        elif token in ("-i", "-o"):
            key = "iifname" if token == "-i" else "oifname"
            exprs.append(match({"meta": {"key": key}}, value.replace("+", "*"), negate))
            i += 2
        elif token == "-p":
            protocol = value
            protocol_index = None if negate else len(exprs)
            left = ({"payload": {"protocol": "ip", "field": "protocol"}} if family == "ip"
                    else {"meta": {"key": "l4proto"}})
            exprs.append(match(left, value, negate))
            i += 2
        elif token == "-m":
            module = value
            i += 2
            options = []
            while i < len(tokens) and tokens[i] not in ("-m", "-j", "-g") and not (
                tokens[i] == "!" and i + 1 < len(tokens) and tokens[i + 1] in ("-m",)
            ):
                options.append(tokens[i])
                i += 1
            if module == "comment":
                comment = options[1]
            elif module in ("tcp", "udp"):
                j = 0
                while j < len(options):
                    neg = options[j] == "!"
                    if neg:
                        j += 1
                    name, arg = options[j], options[j + 1]
                    field = {"--dport": "dport", "--sport": "sport"}[name]
                    if ":" in arg:
                        start, end = arg.split(":")
                        right = {"range": [int(start), int(end)]}
                    else:
                        right = int(arg)
                    if protocol_index is not None:
                        # The port match's own dependency replaces `-p`.
                        exprs.pop(protocol_index)
                        protocol_index = None
                    exprs.append(match({"payload": {"protocol": module, "field": field}}, right, neg))
                    j += 2
            elif module == "limit":
                rate, per = options[options.index("--limit") + 1].split("/")
                burst = (int(options[options.index("--limit-burst") + 1])
                         if "--limit-burst" in options else 5)
                exprs.append({"limit": {"rate": int(rate), "burst": burst, "per": LIMIT_UNITS[per]}})
            else:
                exprs.append({"xt": {"type": "match", "name": module}})
        elif token in ("-j", "-g"):
            target = value
            goto = token == "-g"
            break
        else:
            raise SystemExit(f"unsupported token {token} in {tokens}")
        negate = False
    exprs.append({"counter": {"packets": 0, "bytes": 0}})
    if target is not None:
        if target in VERDICTS:
            exprs.append({VERDICTS[target]: None})
        elif target in chains:
            exprs.append({"goto" if goto else "jump": {"target": target}})
        else:
            exprs.append({"xt": {"type": "target", "name": target}})
    return exprs, comment


def iptables_tables(dump, family, handles):
    """nft JSON objects for the iptables-nft tables of an iptables-save dump.
    Only built-in chains that are used are registered, as iptables-nft does."""
    entries = []
    table = None
    declared = {}
    rules = []
    for line in dump.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("*"):
            table, declared, rules = line[1:], {}, []
            continue
        if line == "COMMIT":
            used = {chain for chain, _ in rules} | {
                expr["jump"]["target"]
                for _, exprs in rules
                for expr in exprs[0]
                if "jump" in expr
            }
            entries.append({"table": {"family": family, "name": table, "handle": handles.next()}})
            for name, policy in declared.items():
                hook = XT_TABLE_HOOKS[table].get(name)
                if hook is not None:
                    if name not in used and policy == "ACCEPT":
                        continue
                    kind = "nat" if table == "nat" else "filter"
                    entries.append({"chain": {
                        "family": family, "table": table, "name": name,
                        "handle": handles.next(), "type": kind, "hook": hook[0],
                        "prio": hook[1], "policy": policy.lower()}})
                else:
                    entries.append({"chain": {"family": family, "table": table,
                                              "name": name, "handle": handles.next()}})
            for chain, (exprs, comment) in rules:
                rule = {"family": family, "table": table, "chain": chain,
                        "handle": handles.next(), "expr": exprs}
                if comment is not None:
                    rule["comment"] = comment
                entries.append({"rule": rule})
            continue
        if line.startswith(":"):
            name, policy = line[1:].split()[:2]
            declared[name] = policy
            continue
        tokens = shlex.split(line)
        assert tokens[0] == "-A", line
        rules.append((tokens[1], iptables_nft_expressions(tokens[2:], family, declared)))
    return entries


def with_counters(dump):
    """`iptables-save -c` output: counters on chains and rules."""
    out = []
    for line in dump.strip().splitlines():
        if line.startswith("-A "):
            out.append("[0:0] " + line)
        else:
            out.append(line)
    return "\n".join(out) + "\n"


def metainfo():
    return {"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3",
                         "json_schema_version": 1}}


# ---------------------------------------------------------------------------
# Docker, iptables mode

DOCKER_V4 = {
    "raw": """
*raw
:PREROUTING ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A PREROUTING -d 172.17.0.2/32 ! -i docker0 -j DROP
COMMIT
""",
    "filter_chains": """
:DOCKER - [0:0]
:DOCKER-BRIDGE - [0:0]
:DOCKER-CT - [0:0]
:DOCKER-FORWARD - [0:0]
:DOCKER-INTERNAL - [0:0]
:DOCKER-USER - [0:0]
""",
    "filter_forward": """
-A FORWARD -j DOCKER-USER
-A FORWARD -j DOCKER-FORWARD
""",
    "filter_rules": """
-A DOCKER -d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT
-A DOCKER ! -i docker0 -o docker0 -j DROP
-A DOCKER-BRIDGE -o docker0 -j DOCKER
-A DOCKER-CT -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A DOCKER-FORWARD -j DOCKER-CT
-A DOCKER-FORWARD -j DOCKER-INTERNAL
-A DOCKER-FORWARD -j DOCKER-BRIDGE
-A DOCKER-FORWARD -i docker0 -j ACCEPT
""",
    "nat": """
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE
-A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80
COMMIT
""",
}

# Docker without IPv6 publications still owns its ip6 chains.
DOCKER_V6_FILTER_CHAINS = DOCKER_V4["filter_chains"]
DOCKER_V6_FILTER_FORWARD = DOCKER_V4["filter_forward"]
DOCKER_V6_FILTER_RULES = """
-A DOCKER-FORWARD -j DOCKER-CT
-A DOCKER-FORWARD -j DOCKER-INTERNAL
-A DOCKER-FORWARD -j DOCKER-BRIDGE
"""
DOCKER_V6_NAT = """
*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A OUTPUT ! -d ::1/128 -m addrtype --dst-type LOCAL -j DOCKER
COMMIT
"""


def filter_table(policies, chains, rules):
    head = "*filter\n" + "".join(f":{name} {policy} [0:0]\n" for name, policy in policies)
    return head + chains.strip() + "\n" + rules.strip() + "\nCOMMIT\n"


# ---------------------------------------------------------------------------
# UFW (iptables-nft frontend)

UFW_V4_CHAINS = "\n".join(f":{name} - [0:0]" for name in [
    "ufw-after-forward", "ufw-after-input", "ufw-after-logging-forward",
    "ufw-after-logging-input", "ufw-after-logging-output", "ufw-after-output",
    "ufw-before-forward", "ufw-before-input", "ufw-before-logging-forward",
    "ufw-before-logging-input", "ufw-before-logging-output", "ufw-before-output",
    "ufw-logging-allow", "ufw-logging-deny", "ufw-not-local", "ufw-reject-forward",
    "ufw-reject-input", "ufw-reject-output", "ufw-skip-to-policy-forward",
    "ufw-skip-to-policy-input", "ufw-skip-to-policy-output", "ufw-track-forward",
    "ufw-track-input", "ufw-track-output", "ufw-user-forward", "ufw-user-input",
    "ufw-user-limit", "ufw-user-limit-accept", "ufw-user-logging-forward",
    "ufw-user-logging-input", "ufw-user-logging-output", "ufw-user-output",
])
UFW_HOOKS = """
-A INPUT -j ufw-before-logging-input
-A INPUT -j ufw-before-input
-A INPUT -j ufw-after-input
-A INPUT -j ufw-after-logging-input
-A INPUT -j ufw-reject-input
-A INPUT -j ufw-track-input
-A FORWARD -j ufw-before-logging-forward
-A FORWARD -j ufw-before-forward
-A FORWARD -j ufw-after-forward
-A FORWARD -j ufw-after-logging-forward
-A FORWARD -j ufw-reject-forward
-A FORWARD -j ufw-track-forward
-A OUTPUT -j ufw-before-logging-output
-A OUTPUT -j ufw-before-output
-A OUTPUT -j ufw-after-output
-A OUTPUT -j ufw-after-logging-output
-A OUTPUT -j ufw-reject-output
-A OUTPUT -j ufw-track-output
"""
UFW_V4_RULES = """
-A ufw-after-input -p udp -m udp --dport 137 -j ufw-skip-to-policy-input
-A ufw-after-input -p udp -m udp --dport 138 -j ufw-skip-to-policy-input
-A ufw-after-input -p tcp -m tcp --dport 139 -j ufw-skip-to-policy-input
-A ufw-after-input -p tcp -m tcp --dport 445 -j ufw-skip-to-policy-input
-A ufw-after-input -p udp -m udp --dport 67 -j ufw-skip-to-policy-input
-A ufw-after-input -p udp -m udp --dport 68 -j ufw-skip-to-policy-input
-A ufw-after-input -m addrtype --dst-type BROADCAST -j ufw-skip-to-policy-input
-A ufw-after-logging-forward -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-after-logging-input -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-before-forward -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 3 -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 11 -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 12 -j ACCEPT
-A ufw-before-forward -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-forward -j ufw-user-forward
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -m conntrack --ctstate INVALID -j ufw-logging-deny
-A ufw-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw-before-input -p icmp -m icmp --icmp-type 3 -j ACCEPT
-A ufw-before-input -p icmp -m icmp --icmp-type 11 -j ACCEPT
-A ufw-before-input -p icmp -m icmp --icmp-type 12 -j ACCEPT
-A ufw-before-input -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-input -p udp -m udp --sport 67 --dport 68 -j ACCEPT
-A ufw-before-input -j ufw-not-local
-A ufw-before-input -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT
-A ufw-before-input -d 239.255.255.250/32 -p udp -m udp --dport 1900 -j ACCEPT
-A ufw-before-input -j ufw-user-input
-A ufw-before-output -o lo -j ACCEPT
-A ufw-before-output -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-output -j ufw-user-output
-A ufw-logging-allow -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW ALLOW] "
-A ufw-logging-deny -m conntrack --ctstate INVALID -m limit --limit 3/min --limit-burst 10 -j RETURN
-A ufw-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN
-A ufw-not-local -m addrtype --dst-type MULTICAST -j RETURN
-A ufw-not-local -m addrtype --dst-type BROADCAST -j RETURN
-A ufw-not-local -m limit --limit 3/min --limit-burst 10 -j ufw-logging-deny
-A ufw-not-local -j DROP
-A ufw-skip-to-policy-forward -j DROP
-A ufw-skip-to-policy-input -j DROP
-A ufw-skip-to-policy-output -j ACCEPT
-A ufw-track-output -p tcp -m conntrack --ctstate NEW -j ACCEPT
-A ufw-track-output -p udp -m conntrack --ctstate NEW -j ACCEPT
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
-A ufw-user-input -p tcp -m tcp --dport 3306 -j DROP
-A ufw-user-limit -m limit --limit 3/min -j LOG --log-prefix "[UFW LIMIT BLOCK] "
-A ufw-user-limit -j REJECT --reject-with icmp-port-unreachable
-A ufw-user-limit-accept -j ACCEPT
"""
UFW_V6_CHAINS = UFW_V4_CHAINS.replace("ufw-", "ufw6-")
UFW_V6_HOOKS = UFW_HOOKS.replace("ufw-", "ufw6-")
UFW_V6_RULES = """
-A ufw6-after-input -p udp -m udp --dport 137 -j ufw6-skip-to-policy-input
-A ufw6-after-input -p udp -m udp --dport 138 -j ufw6-skip-to-policy-input
-A ufw6-after-input -p tcp -m tcp --dport 139 -j ufw6-skip-to-policy-input
-A ufw6-after-input -p tcp -m tcp --dport 445 -j ufw6-skip-to-policy-input
-A ufw6-after-input -p udp -m udp --dport 546 -j ufw6-skip-to-policy-input
-A ufw6-after-input -p udp -m udp --dport 547 -j ufw6-skip-to-policy-input
-A ufw6-after-logging-input -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw6-before-forward -m rt --rt-type 0 -j DROP
-A ufw6-before-forward -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw6-before-forward -j ufw6-user-forward
-A ufw6-before-input -i lo -j ACCEPT
-A ufw6-before-input -m rt --rt-type 0 -j DROP
-A ufw6-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw6-before-input -m conntrack --ctstate INVALID -j ufw6-logging-deny
-A ufw6-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 1 -j ACCEPT
-A ufw6-before-input -p ipv6-icmp -m icmp6 --icmpv6-type 128 -j ACCEPT
-A ufw6-before-input -s fe80::/10 -d fe80::/10 -p udp -m udp --sport 547 --dport 546 -j ACCEPT
-A ufw6-before-input -d ff02::fb/128 -p udp -m udp --dport 5353 -j ACCEPT
-A ufw6-before-input -j ufw6-user-input
-A ufw6-before-output -o lo -j ACCEPT
-A ufw6-before-output -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw6-before-output -j ufw6-user-output
-A ufw6-logging-deny -m conntrack --ctstate INVALID -m limit --limit 3/min --limit-burst 10 -j RETURN
-A ufw6-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw6-skip-to-policy-forward -j DROP
-A ufw6-skip-to-policy-input -j DROP
-A ufw6-skip-to-policy-output -j ACCEPT
-A ufw6-track-output -p tcp -m conntrack --ctstate NEW -j ACCEPT
-A ufw6-track-output -p udp -m conntrack --ctstate NEW -j ACCEPT
-A ufw6-user-input -p tcp -m tcp --dport 22 -j ACCEPT
-A ufw6-user-input -p tcp -m tcp --dport 3306 -j DROP
"""
UFW_V6_CHAINS = UFW_V6_CHAINS.replace(":ufw6-not-local - [0:0]\n", "").replace(
    ":ufw6-logging-allow - [0:0]\n", "")
UFW_POLICIES = [("INPUT", "DROP"), ("FORWARD", "DROP"), ("OUTPUT", "ACCEPT")]


# ---------------------------------------------------------------------------
# Native nftables tables

def rule(family, table, chain, handles, *exprs, comment=None):
    value = {"family": family, "table": table, "chain": chain,
             "handle": handles.next(), "expr": list(exprs)}
    if comment is not None:
        value["comment"] = comment
    return {"rule": value}


def chain(family, table, name, handles, hook=None, prio=None, kind="filter", policy="accept"):
    value = {"family": family, "table": table, "name": name, "handle": handles.next()}
    if hook is not None:
        value.update({"type": kind, "hook": hook, "prio": prio, "policy": policy})
    return {"chain": value}


COUNTER = {"counter": {"packets": 0, "bytes": 0}}


def docker_bridges(family, handles):
    """Docker native nftables mode, from moby's nftabler golden."""
    t = "docker-bridges"
    ip = family
    container = "172.17.0.2" if family == "ip" else "fd00:dead:beef::2"
    subnet = ({"prefix": {"addr": "172.17.0.0", "len": 16}} if family == "ip"
              else {"prefix": {"addr": "fd00:dead:beef::", "len": 64}})
    loopback = ({"prefix": {"addr": "127.0.0.0", "len": 8}} if family == "ip" else "::1")
    fib_local = match({"fib": {"result": "type", "flags": ["daddr"]}}, "local")
    entries = [{"table": {"family": family, "name": t, "handle": handles.next()}}]
    for name, target in [
        ("filter-forward-in-jumps", "filter-forward-in__docker0"),
        ("filter-forward-out-jumps", "filter-forward-out__docker0"),
        ("nat-postrouting-in-jumps", "nat-postrouting-in__docker0"),
        ("nat-postrouting-out-jumps", "nat-postrouting-out__docker0"),
    ]:
        entries.append({"map": {"family": family, "name": name, "table": t, "type": "ifname",
                                "handle": handles.next(), "map": "verdict",
                                "elem": [["docker0", {"jump": {"target": target}}]]}})
    entries += [
        chain(family, t, "filter-FORWARD", handles, "forward", 0),
        chain(family, t, "nat-OUTPUT", handles, "output", -100, "nat"),
        chain(family, t, "nat-POSTROUTING", handles, "postrouting", 100, "nat"),
        chain(family, t, "nat-PREROUTING", handles, "prerouting", -100, "nat"),
        chain(family, t, "nat-prerouting-and-output", handles),
        chain(family, t, "raw-PREROUTING", handles, "prerouting", -300),
        chain(family, t, "filter-forward-in__docker0", handles),
        chain(family, t, "filter-forward-out__docker0", handles),
        chain(family, t, "nat-postrouting-in__docker0", handles),
        chain(family, t, "nat-postrouting-out__docker0", handles),
        rule(family, t, "filter-FORWARD", handles,
             {"vmap": {"key": {"meta": {"key": "oifname"}}, "data": "@filter-forward-in-jumps"}}),
        rule(family, t, "filter-FORWARD", handles,
             {"vmap": {"key": {"meta": {"key": "iifname"}}, "data": "@filter-forward-out-jumps"}}),
        rule(family, t, "nat-OUTPUT", handles,
             match({"payload": {"protocol": ip, "field": "daddr"}}, loopback, True), fib_local,
             COUNTER, {"jump": {"target": "nat-prerouting-and-output"}}),
        rule(family, t, "nat-POSTROUTING", handles,
             {"vmap": {"key": {"meta": {"key": "iifname"}}, "data": "@nat-postrouting-out-jumps"}}),
        rule(family, t, "nat-POSTROUTING", handles,
             {"vmap": {"key": {"meta": {"key": "oifname"}}, "data": "@nat-postrouting-in-jumps"}}),
        rule(family, t, "nat-PREROUTING", handles, fib_local, COUNTER,
             {"jump": {"target": "nat-prerouting-and-output"}}),
        rule(family, t, "nat-prerouting-and-output", handles,
             match({"meta": {"key": "iifname"}}, "docker0", True),
             match({"payload": {"protocol": "tcp", "field": "dport"}}, 8080), COUNTER,
             {"dnat": {"addr": container, "port": 80}}, comment="DNAT"),
        rule(family, t, "raw-PREROUTING", handles,
             match({"payload": {"protocol": ip, "field": "daddr"}}, container),
             match({"meta": {"key": "iifname"}}, "docker0", True), COUNTER, {"drop": None},
             comment="DROP DIRECT ACCESS"),
        rule(family, t, "filter-forward-in__docker0", handles,
             match({"ct": {"key": "state"}}, ["established", "related"], op="in"), COUNTER, {"accept": None}),
        rule(family, t, "filter-forward-in__docker0", handles,
             match({"meta": {"key": "iifname"}}, "docker0"), COUNTER, {"accept": None},
             comment="ICC"),
        rule(family, t, "filter-forward-in__docker0", handles,
             match({"payload": {"protocol": ip, "field": "daddr"}}, container),
             match({"payload": {"protocol": "tcp", "field": "dport"}}, 80), COUNTER,
             {"accept": None}),
        rule(family, t, "filter-forward-in__docker0", handles, COUNTER, {"drop": None},
             comment="UNPUBLISHED PORT DROP"),
        rule(family, t, "filter-forward-out__docker0", handles,
             match({"ct": {"key": "state"}}, ["established", "related"], op="in"), COUNTER, {"accept": None}),
        rule(family, t, "filter-forward-out__docker0", handles, COUNTER, {"accept": None},
             comment="OUTGOING"),
        rule(family, t, "nat-postrouting-out__docker0", handles,
             match({"meta": {"key": "oifname"}}, "docker0", True),
             match({"payload": {"protocol": ip, "field": "saddr"}}, subnet), COUNTER,
             {"masquerade": None}, comment="MASQUERADE"),
    ]
    return entries


def firewalld(handles, docker_zone=False):
    """firewalld's inet table (nftables backend), from nftables.py."""
    f, t = "inet", "firewalld"
    entries = [{"table": {"family": f, "name": t, "handle": handles.next()}}]
    def jump(target):
        return {"jump": {"target": target}}
    est = match({"ct": {"key": "state"}}, {"set": ["established", "related"]})
    dnat = {"match": {"op": "in", "left": {"ct": {"key": "status"}}, "right": "dnat"}}
    reject = {"reject": {"type": "icmpx", "expr": "admin-prohibited"}}
    rfc3964 = match({"payload": {"protocol": "ip6", "field": "daddr"}}, {"set": [
        {"prefix": {"addr": "::", "len": 96}},
        {"prefix": {"addr": "::ffff:0.0.0.0", "len": 96}},
        {"prefix": {"addr": "2002::", "len": 24}},
        {"prefix": {"addr": "2002:a00::", "len": 24}},
        {"prefix": {"addr": "2002:7f00::", "len": 24}},
        {"prefix": {"addr": "2002:ac10::", "len": 28}},
        {"prefix": {"addr": "2002:c0a8::", "len": 32}},
        {"prefix": {"addr": "2002:a9fe::", "len": 32}},
        {"prefix": {"addr": "2002:e000::", "len": 19}}]})
    reject6 = {"reject": {"type": "icmpv6", "expr": "addr-unreachable"}}
    zones = [("public", "eth0")] + ([("docker", "docker0")] if docker_zone else [])
    names = []
    base = [
        ("mangle_PREROUTING", "prerouting", -140, "filter"),
        ("nat_PREROUTING", "prerouting", -90, "nat"),
        ("nat_POSTROUTING", "postrouting", 110, "nat"),
        ("nat_OUTPUT", "output", -90, "nat"),
        ("filter_PREROUTING", "prerouting", 10, "filter"),
        ("filter_INPUT", "input", 10, "filter"),
        ("filter_FORWARD", "forward", 10, "filter"),
        ("filter_OUTPUT", "output", 10, "filter"),
    ]
    for name, hook, prio, kind in base:
        entries.append(chain(f, t, name, handles, hook, prio, kind))
    regular = [
        "mangle_PREROUTING_dispatch", "nat_PREROUTING_dispatch", "nat_POSTROUTING_dispatch",
        "nat_OUTPUT_dispatch", "filter_INPUT_dispatch", "filter_FORWARD_dispatch",
        "filter_OUTPUT_dispatch",
    ]
    for zone, _ in zones:
        regular += [f"mangle_PRE_{zone}_dispatch", f"mangle_PRE_{zone}",
                    f"nat_PRE_{zone}_dispatch", f"nat_PRE_{zone}",
                    f"filter_IN_{zone}_to_HOST", f"filter_IN_{zone}"]
        regular += [f"mangle_PRE_{zone}_{s}" for s in ("pre", "log", "deny", "allow", "post")]
        regular += [f"nat_PRE_{zone}_{s}" for s in ("pre", "log", "deny", "allow", "post")]
        regular += [f"filter_IN_{zone}_{s}" for s in ("pre", "log", "deny", "allow", "post")]
    regular += ["filter_IN_policy_allow-host-ipv6"] + [
        f"filter_IN_policy_allow-host-ipv6_{s}" for s in ("pre", "log", "deny", "allow", "post")]
    for name in regular:
        entries.append(chain(f, t, name, handles))
    r = lambda c, *e: entries.append(rule(f, t, c, handles, *e))
    r("mangle_PREROUTING", jump("mangle_PREROUTING_dispatch"))
    r("nat_PREROUTING", jump("nat_PREROUTING_dispatch"))
    r("nat_POSTROUTING", jump("nat_POSTROUTING_dispatch"))
    r("nat_OUTPUT", jump("nat_OUTPUT_dispatch"))
    r("filter_PREROUTING", match({"payload": {"protocol": "icmpv6", "field": "type"}},
                                 {"set": ["nd-router-advert", "nd-neighbor-solicit"]}),
      {"accept": None})
    r("filter_PREROUTING", match({"meta": {"key": "nfproto"}}, "ipv6"),
      match({"fib": {"flags": ["saddr", "mark", "iif"], "result": "oif"}}, False), {"drop": None})
    r("filter_INPUT", est, {"accept": None})
    r("filter_INPUT", dnat, {"accept": None})
    r("filter_INPUT", match({"meta": {"key": "iifname"}}, "lo"), {"accept": None})
    r("filter_INPUT", match({"ct": {"key": "state"}}, "invalid", op="in"), {"drop": None})
    r("filter_INPUT", jump("filter_INPUT_dispatch"))
    r("filter_INPUT", reject)
    r("filter_FORWARD", est, {"accept": None})
    r("filter_FORWARD", dnat, {"accept": None})
    r("filter_FORWARD", match({"meta": {"key": "iifname"}}, "lo"), {"accept": None})
    r("filter_FORWARD", match({"ct": {"key": "state"}}, "invalid", op="in"), {"drop": None})
    r("filter_FORWARD", rfc3964, reject6)
    r("filter_FORWARD", jump("filter_FORWARD_dispatch"))
    r("filter_FORWARD", reject)
    r("filter_OUTPUT", est, {"accept": None})
    r("filter_OUTPUT", dnat, {"accept": None})
    r("filter_OUTPUT", match({"meta": {"key": "oifname"}}, "lo"), {"accept": None})
    r("filter_OUTPUT", rfc3964, reject6)
    r("filter_OUTPUT", jump("filter_OUTPUT_dispatch"))
    for zone, interface in zones:
        iif = match({"meta": {"key": "iifname"}}, interface)
        r("mangle_PREROUTING_dispatch", iif, jump(f"mangle_PRE_{zone}_dispatch"))
        r("nat_PREROUTING_dispatch", iif, jump(f"nat_PRE_{zone}_dispatch"))
        r("filter_INPUT_dispatch", iif, jump(f"filter_IN_{zone}_to_HOST"))
    # The default zone catches every other interface.
    r("mangle_PREROUTING_dispatch", jump("mangle_PRE_public_dispatch"))
    r("nat_PREROUTING_dispatch", jump("nat_PRE_public_dispatch"))
    r("filter_INPUT_dispatch", jump("filter_IN_public_to_HOST"))
    for s in ("pre", "log", "deny", "allow", "post"):
        r("filter_IN_policy_allow-host-ipv6", jump(f"filter_IN_policy_allow-host-ipv6_{s}"))
    for kind in ("nd-neighbor-advert", "nd-neighbor-solicit", "nd-router-advert", "nd-redirect"):
        r("filter_IN_policy_allow-host-ipv6_allow",
          match({"payload": {"protocol": "icmpv6", "field": "type"}}, kind), {"accept": None})
    for zone, _ in zones:
        r(f"mangle_PRE_{zone}_dispatch", jump(f"mangle_PRE_{zone}"))
        r(f"mangle_PRE_{zone}_dispatch", {"accept": None})
        r(f"nat_PRE_{zone}_dispatch", jump(f"nat_PRE_{zone}"))
        r(f"nat_PRE_{zone}_dispatch", {"accept": None})
        for s in ("pre", "log", "deny", "allow", "post"):
            r(f"mangle_PRE_{zone}", jump(f"mangle_PRE_{zone}_{s}"))
            r(f"nat_PRE_{zone}", jump(f"nat_PRE_{zone}_{s}"))
            r(f"filter_IN_{zone}", jump(f"filter_IN_{zone}_{s}"))
        r(f"filter_IN_{zone}_to_HOST", jump("filter_IN_policy_allow-host-ipv6"))
        r(f"filter_IN_{zone}_to_HOST", jump(f"filter_IN_{zone}"))
        if zone == "public":
            r("filter_IN_public", match({"meta": {"key": "l4proto"}}, {"set": ["icmp", "ipv6-icmp"]}),
              {"accept": None})
            r("filter_IN_public_allow",
              match({"payload": {"protocol": "tcp", "field": "dport"}}, 22), {"accept": None})
            r("filter_IN_public_allow",
              match({"payload": {"protocol": "ip6", "field": "daddr"}},
                    {"prefix": {"addr": "fe80::", "len": 64}}),
              match({"payload": {"protocol": "udp", "field": "dport"}}, 546), {"accept": None})
            r("filter_IN_public_to_HOST", reject)
        else:
            r(f"filter_IN_{zone}_to_HOST", {"accept": None})
    return entries


# ---------------------------------------------------------------------------

def write(name, document):
    (HERE / name).write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")


def write_text(name, text):
    (HERE / name).write_text(text, encoding="utf-8")


def docker_dumps(ufw=False):
    v4_policies = UFW_POLICIES if ufw else [("INPUT", "ACCEPT"), ("FORWARD", "DROP"), ("OUTPUT", "ACCEPT")]
    v6_policies = UFW_POLICIES if ufw else [("INPUT", "ACCEPT"), ("FORWARD", "ACCEPT"), ("OUTPUT", "ACCEPT")]
    v4_chains = DOCKER_V4["filter_chains"] + (UFW_V4_CHAINS if ufw else "")
    v4_rules = DOCKER_V4["filter_forward"] + (UFW_HOOKS + UFW_V4_RULES if ufw else "") + DOCKER_V4["filter_rules"]
    v6_chains = DOCKER_V6_FILTER_CHAINS + (UFW_V6_CHAINS if ufw else "")
    v6_rules = DOCKER_V6_FILTER_FORWARD + (UFW_V6_HOOKS + UFW_V6_RULES if ufw else "") + DOCKER_V6_FILTER_RULES
    v4 = DOCKER_V4["raw"] + filter_table(v4_policies, v4_chains, v4_rules) + DOCKER_V4["nat"]
    v6 = filter_table(v6_policies, v6_chains, v6_rules) + DOCKER_V6_NAT
    return v4, v6


def emit_iptables(stem, v4, v6, extra=()):
    handles = Handles()
    entries = [metainfo()] + iptables_tables(v4, "ip", handles) + iptables_tables(v6, "ip6", handles)
    entries += list(extra)
    write(f"{stem}-ruleset.json", {"nftables": entries})
    write_text(f"{stem}-iptables-save-v4.txt", "# Generated by iptables-nft-save v1.8.10 (nf_tables)\n" + with_counters(v4))
    write_text(f"{stem}-ip6tables-save-v6.txt", "# Generated by ip6tables-nft-save v1.8.10 (nf_tables)\n" + with_counters(v6))


def main():
    # Docker in iptables mode alone is a real capture now
    # (captured/docker-iptables-published-*); its rules are still used below.
    ufw_v4 = filter_table(UFW_POLICIES, UFW_V4_CHAINS, UFW_HOOKS + UFW_V4_RULES)
    ufw_v6 = filter_table(UFW_POLICIES, UFW_V6_CHAINS, UFW_V6_HOOKS + UFW_V6_RULES)
    emit_iptables("ufw", ufw_v4, ufw_v6)

    v4, v6 = docker_dumps(ufw=True)
    emit_iptables("ufw-docker", v4, v6)

    handles = Handles()
    write("docker-nftables-published-ruleset.json", {"nftables": [metainfo()]
          + docker_bridges("ip", handles) + docker_bridges("ip6", handles)})

    handles = Handles()
    write("firewalld-ruleset.json", {"nftables": [metainfo()] + firewalld(handles)})

    # firewalld with Docker in iptables mode: Docker's iptables-nft tables
    # plus the docker zone it adds to firewalld.
    v4, v6 = docker_dumps()
    handles = Handles()
    entries = [metainfo()] + firewalld(handles, docker_zone=True)
    entries += iptables_tables(v4, "ip", handles) + iptables_tables(v6, "ip6", handles)
    write("firewalld-docker-ruleset.json", {"nftables": entries})
    write_text("firewalld-docker-iptables-save-v4.txt", "# Generated by iptables-nft-save v1.8.10 (nf_tables)\n" + with_counters(v4))
    write_text("firewalld-docker-ip6tables-save-v6.txt", "# Generated by ip6tables-nft-save v1.8.10 (nf_tables)\n" + with_counters(v6))

    # iptables-legacy active: no nftables state; the legacy dump holds the
    # KVM scenario's drop and a fail2ban-style user chain.
    write("legacy-active-ruleset.json", {"nftables": [metainfo()]})
    write_text("legacy-active-iptables-legacy-save-v4.txt", with_counters("""
# Generated by iptables-legacy-save v1.8.10
*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:f2b-sshd - [0:0]
-A INPUT -p tcp -m tcp --dport 65499 -j DROP
-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd
-A f2b-sshd -s 203.0.113.7/32 -j REJECT --reject-with icmp-port-unreachable
-A f2b-sshd -j RETURN
COMMIT
"""))


if __name__ == "__main__":
    main()
