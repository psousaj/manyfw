#!/usr/bin/env python3
"""What a foreign ruleset puts on the INPUT hook (#69). Host side only.

Usage: nft-input.py chains FILE | holds ADDRESS FILE | empty-filters FILE

FILE is `nft --json list ruleset`. ManyFW's own table is left out. `chains`
prints one line per foreign base chain on the INPUT hook. `holds` exits 0 when
a foreign rule or set element names ADDRESS, 1 when none does.
`empty-filters` prints the family of each `ip`/`ip6` table `filter` that holds
nothing but base chains with an accept policy.
"""
import json
import sys


def foreign(path):
    """The (kind, object) pairs of the listing that are not ManyFW's."""
    with open(path, encoding="utf-8") as source:
        entries = json.load(source)["nftables"]
    for entry in entries:
        kind, value = next(iter(entry.items()))
        if kind == "metainfo":
            continue
        table = value.get("name") if kind == "table" else value.get("table")
        if value.get("family") != "inet" or table != "manyfw":
            yield kind, value


def input_chains(path):
    return [f"{value['family']} {value['table']} {value['name']} priority {value.get('prio')} "
            f"policy {value.get('policy')}"
            for kind, value in foreign(path) if kind == "chain" and value.get("hook") == "input"]


def names(value, address):
    if isinstance(value, dict):
        return any(names(child, address) for child in value.values())
    if isinstance(value, list):
        return any(names(child, address) for child in value)
    return value == address


def holds(path, address):
    return any(names(value.get("expr" if kind == "rule" else "elem"), address)
               for kind, value in foreign(path) if kind in ("rule", "set", "element", "map"))


def empty_filters(path):
    objects = list(foreign(path))
    found = []
    for family in ("ip", "ip6"):
        table = [(kind, value) for kind, value in objects if value.get("family") == family
                 and value.get("name" if kind == "table" else "table") == "filter"]
        if table and all(kind == "table" or (kind == "chain" and "hook" in value
                                             and value.get("policy") == "accept")
                         for kind, value in table):
            found.append(family)
    return found


def main(argv):
    if len(argv) == 2 and argv[0] == "chains":
        for line in input_chains(argv[1]):
            print(line)
        return 0
    if len(argv) == 3 and argv[0] == "holds":
        return 0 if holds(argv[2], argv[1]) else 1
    if len(argv) == 2 and argv[0] == "empty-filters":
        for family in empty_filters(argv[1]):
            print(family)
        return 0
    print("usage: nft-input.py chains FILE | holds ADDRESS FILE | empty-filters FILE",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
