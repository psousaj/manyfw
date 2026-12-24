#!/usr/bin/env python3
"""GUEST ONLY (#69): the raw firewall state, for foreign-state comparison."""
import json
import os
import shutil
import subprocess
import sys

PATH = "/usr/sbin:/usr/bin:/sbin:/bin"


def output(*command):
    if shutil.which(command[0], path=PATH) is None:
        return ""
    done = subprocess.run(command, capture_output=True, text=True, check=False,
                          env={**os.environ, "PATH": PATH})
    if done.returncode:
        sys.exit(f"{' '.join(command)} failed: {done.stderr.strip()}")
    return done.stdout


snapshot = {"nft": json.loads(output("nft", "--json", "list", "ruleset") or '{"nftables": []}')}
for name in ("iptables", "ip6tables", "iptables-legacy", "ip6tables-legacy"):
    snapshot[name] = output(name + "-save")
json.dump(snapshot, sys.stdout)
