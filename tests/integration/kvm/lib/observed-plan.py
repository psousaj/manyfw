#!/usr/bin/env python3
"""Assertions of the `observed-apply` production recovery shard (#65 stage 6).

The shard drives `manyfw plan -f POLICY --observe` and
`manyfw apply -f POLICY` (the product observes the host itself: no harness
bundle builder) on a bare host and in both Docker modes. The suite collects
evidence in the guest and judges it here, so every judgement is offline
testable (`evidence/test_observed_plan.py`) and never rests on a heredoc.

Each command prints nothing and exits 0 when the evidence proves its claim;
otherwise it exits 1 with the reason on stderr. A file that cannot be read or
parsed proves nothing and fails.

  bare-plan PLAN               the planner bundle of the bare-host policy:
                               applicable, with INPUT, OUTPUT, NAT and the
                               FORWARD default planned on hooks the adapter
                               proved have no foreign base chain
  docker-plan PLAN CONTAINER   the Docker policy's plan: applicable, the
                               allowed publication reopened by its rule and
                               the unlabelled container CONTAINER (a full
                               Docker ID) closed as `container:<id>`
  apply-report REPORT KIND [CONTAINER]
                               Apply's output for a policy (KIND `bare` or
                               `docker`): awaiting confirmation, planned from
                               the policy, its operations by chain
  dry-run-report REPORT        `apply --dry-run` of a policy: would apply,
                               every check passed (the policy's observation
                               first), no transaction and no token
  owned-layout LISTING KIND    the owned table's base chains: the hooks the
                               policy needs and no other
  empty-ruleset LISTING        `nft --json list ruleset`: no table at all
  empty-iptables DUMP          `iptables-save` output: no table and no rule
  empty-table-names FILE       `/proc/net/ip_tables_names` or `ip6_tables_names`:
                               no iptables-legacy table (an absent file is empty)
  no-docker-bridge LINKS       `ip -j link show`: no `docker0`, no `br-<12 hex>`
  no-probe-table LISTING       no `manyfw_probe_<digits>` table remains
  check-count KIND ARCHIVE     prints the number of CHECK-PROBE (`probe`, the
                               capability probe) or CHECK-OWNED (`owned`, the
                               dry run's change) batches
  check-grew KIND BEFORE AFTER the archive gained at least one of that kind
  apply-review STDERR [KIND]   Apply's stderr for a policy, the token on stdin:
                               the review (`review:` header and operation
                               lines, in order) is there and holds no token
  records-unchanged BEFORE AFTER
                               two listings of the transaction and arm
                               directories are identical
"""
import json
import re
import sys

BARE_HOOKS = {"input", "forward", "output", "prerouting", "postrouting"}
DOCKER_HOOKS = {"input", "forward"}
CHAINS_BY_KIND = {
    "bare": {"input", "forward", "output", "dstnat", "srcnat"},
    "docker": {"input", "forward"},
}
HOOKS_BY_KIND = {"bare": BARE_HOOKS, "docker": DOCKER_HOOKS}
PROBE_TABLE = re.compile(r"manyfw_probe_[0-9]+")
DOCKER_BRIDGE = re.compile(r"br-[0-9a-f]{12}")
PROBE_TAG = "CHECK-PROBE "
OWNED_TAG = "CHECK-OWNED "
TAGS = {"probe": PROBE_TAG, "owned": OWNED_TAG}


class Failure(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Failure(reason)


def load(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as error:
        raise Failure(f"unusable evidence {path}: {error}") from error


def read(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except OSError as error:
        raise Failure(f"unusable evidence {path}: {error}") from error


def as_dict(value, what):
    require(isinstance(value, dict), f"{what} is not an object")
    return value


def operations(plan):
    found = plan.get("operations")
    require(isinstance(found, list), "the plan has no operation list")
    return found


def of_kind(plan, kind):
    return [op[kind] for op in operations(plan) if isinstance(op, dict) and kind in op]


def bundle(path):
    document = as_dict(load(path), "the planner bundle")
    return (as_dict(document.get("input"), "the bundle's planner input"),
            as_dict(document.get("plan"), "the bundle's plan"))


def hook_set(value, what):
    require(isinstance(value, list) and all(isinstance(hook, str) for hook in value),
            f"{what} is not a list of hooks")
    return set(value)


def bare_plan(path):
    planner_input, plan = bundle(path)
    require(plan.get("applicability") == "Applicable",
            f"the bare-host plan is not applicable: {plan.get('applicability')!r}")
    observation = as_dict(
        as_dict(planner_input.get("backend"), "the backend observation").get("observation"),
        "the backend's observation")
    require(observation.get("owned_table") == "absent",
            f"the owned table was not observed absent: {observation.get('owned_table')!r}")
    observed = hook_set(observation.get("hooks_without_foreign_chains"),
                        "the observation's hooks_without_foreign_chains")
    require(observed == BARE_HOOKS,
            f"the adapter did not prove every hook bare: {sorted(observed)}")
    preconditions = as_dict(plan.get("preconditions"), "the plan's preconditions")
    recorded = hook_set(preconditions.get("hooks_without_foreign_chains"),
                        "the plan's hooks_without_foreign_chains")
    require(recorded == BARE_HOOKS,
            f"the plan does not record every hook as resting on that evidence: {sorted(recorded)}")
    required = hook_set(preconditions.get("required_hooks"), "the plan's required hooks")
    require(required == BARE_HOOKS, f"the plan's required hooks: {sorted(required)}")
    defaults = of_kind(plan, "SetManagedDefault")
    input_defaults = {d.get("family"): d.get("managed_resource")
                      for d in defaults if d.get("path") == "input"}
    require(input_defaults == {"ipv4": "manyfw-input-v4", "ipv6": "manyfw-input-v6"},
            f"INPUT is not named by the planner: {input_defaults!r}")
    forward = {d.get("family"): d.get("action")
               for d in defaults if d.get("path") == "forward"}
    require(forward == {"ipv4": "Deny", "ipv6": "Deny"},
            f"the FORWARD default is not planned: {forward!r}")
    rules = of_kind(plan, "EnsureRule")
    # The policy has IPv4 INPUT rules only; the deny default still closes
    # INPUT for both families (owner decision, 2026-12-09), with the whole
    # baseline (established/related, loopback) of each.
    input_families = {r.get("family") for r in rules if r.get("path") == "input"}
    require(input_families == {"ipv4"},
            f"the INPUT rules are not the policy's IPv4 ones: {sorted(map(str, input_families))}")
    input_states = {s.get("family") for s in of_kind(plan, "ConnectionState")
                    if s.get("path") == "input"}
    require(input_states == {"ipv4", "ipv6"},
            f"the INPUT baseline is not planned for both families: {sorted(map(str, input_states))}")
    require(any(r.get("path") == "output" for r in rules), "no OUTPUT rule is planned")
    translations = {t.get("managed_resource") for t in of_kind(plan, "EnsureTranslation")}
    require({"manyfw-dstnat-v4", "manyfw-srcnat-v4"} <= translations,
            f"the NAT chains are not both planned: {sorted(map(str, translations))}")
    ownership = plan.get("ownership")
    require(isinstance(ownership, list) and any(
        isinstance(b, dict) and b.get("resource") == "manyfw-input-v4"
        and str(b.get("owner")).lower() == "manyfw" for b in ownership),
        "ManyFW's INPUT chain is not recorded as its own")


MIN_ID_PREFIX = 12
HEX = re.compile(r"[0-9a-f]+")


def container_prefixes(identity, container):
    """`identity` is `container:<id>`, the id Docker's, perhaps a prefix: both
    are lowercase hex IDs of at least 12 characters (a short or empty prefix
    would match any container), and one must be a prefix of the other."""
    if not identity.startswith("container:"):
        return False
    identifier = identity[len("container:"):]
    for value in (identifier, container):
        if len(value) < MIN_ID_PREFIX or not HEX.fullmatch(value):
            return False
    return container.startswith(identifier) or identifier.startswith(container)


def closures(plan):
    found = plan.get("forward_default_closures")
    require(isinstance(found, list) and found,
            "the plan lists no publication the FORWARD default closes")
    return [as_dict(closure, "a closure") for closure in found]


def docker_plan(path, container):
    _, plan = bundle(path)
    require(plan.get("applicability") == "Applicable",
            f"the Docker plan is not applicable: {plan.get('applicability')!r}")
    listed = closures(plan)
    unlabelled = [c for c in listed
                  if isinstance(c.get("identity"), str)
                  and container_prefixes(c["identity"], container)]
    require(len(unlabelled) == 1,
            f"the unlabelled container is not listed once as container:<id>: "
            f"{[c.get('identity') for c in listed]!r}")
    require(unlabelled[0].get("coverage") == "closed",
            f"the unlabelled container's publication is not closed: {unlabelled[0].get('coverage')!r}")
    require(unlabelled[0].get("allowed_by") == [],
            "an allow reopens the unlabelled container's publication")
    labelled = [c for c in listed if c.get("identity") == "docker:issue51-web"]
    require(len(labelled) == 1, f"the allowed service is not listed once: {labelled!r}")
    require(labelled[0].get("coverage") == "reopened"
            and labelled[0].get("allowed_by") == ["obs-published-web"],
            f"the allowed publication is not reopened by its rule: {labelled[0]!r}")
    allows = [r for r in of_kind(plan, "EnsureRule")
              if r.get("path") == "forward" and r.get("rule_id") == "obs-published-web"]
    require(allows, "the FORWARD allow of the published service is not planned")
    for allow in allows:
        require(allow.get("action") == "Allow" and allow.get("publication") == "Nat",
                f"the FORWARD allow does not rest on a verified DNAT publication: "
                f"{allow.get('action')!r} / {allow.get('publication')!r}")
    defaults = [d for d in of_kind(plan, "SetManagedDefault") if d.get("path") == "forward"]
    require(sorted(d.get("family") for d in defaults) == ["ipv4", "ipv6"]
            and all(d.get("action") == "Deny" for d in defaults),
            f"the FORWARD deny default is not planned: {defaults!r}")


def apply_report(path, kind, container=None):
    require(kind in CHAINS_BY_KIND, f"unknown scenario kind {kind!r}")
    report = as_dict(load(path), "Apply's output")
    require(report.get("status") == "awaiting_confirmation",
            f"Apply's status: {report.get('status')!r}")
    require(report.get("plan_source") == "policy",
            f"the plan was not made from the policy: {report.get('plan_source')!r}")
    require(isinstance(report.get("transaction_id"), str) and report["transaction_id"],
            "Apply reports no transaction")
    # Where to confirm from: a NEW connection (owner decision, 2026-12-09).
    instructions = report.get("confirm_instructions")
    require(isinstance(instructions, str) and "NEW connection" in instructions
            and "ControlMaster" in instructions,
            "Apply's report does not say to confirm from a new connection")
    by_chain = as_dict(report.get("operations_by_chain"), "operations_by_chain")
    require(set(by_chain) == CHAINS_BY_KIND[kind],
            f"operations_by_chain names {sorted(by_chain)}, expected "
            f"{sorted(CHAINS_BY_KIND[kind])}")
    require(all(isinstance(lines, list) and lines for lines in by_chain.values()),
            "a chain of operations_by_chain lists no operation")
    if kind == "docker":
        require(isinstance(container, str) and container, "the unlabelled container is unnamed")
        listed = closures({"forward_default_closures": report.get("forward_default_closures")})
        require(any(isinstance(c.get("identity"), str)
                    and container_prefixes(c["identity"], container)
                    and c.get("coverage") == "closed" for c in listed),
                "Apply does not list the unlabelled container's closed publication "
                "as container:<id>")


def apply_review(path, token, kind="bare"):
    """What Apply printed before it started the transaction of a policy: the
    review, never the token (it exists only after the start)."""
    require(isinstance(token, str) and len(token.strip()) >= 8,
            "the confirmation token to look for is missing or too short")
    text = read(path)
    require(token.strip() not in text, "Apply's stderr holds the confirmation token")
    lines = [line for line in text.splitlines() if line.startswith("review: ")]
    require(lines, "Apply printed no review before it started")
    require(lines[0].startswith("review: Apply observed this host and planned the policy"),
            f"the review does not start with its header: {lines[0]!r}")
    require(any(line.startswith("review: input: ") for line in lines),
            "the review lists no INPUT operation")
    require(any(line.startswith("review: confirm: confirm only from a NEW connection")
                for line in lines),
            "the review does not say to confirm from a new connection")
    if kind == "bare":
        require(any(line.startswith("review: output: ") for line in lines),
                "the review lists no OUTPUT operation")
        # The policy has no IPv6 INPUT allow and the guest has a global IPv6
        # address (the client namespace's veth): Apply warns before it starts.
        require("warning: IPv6 INPUT is closed by the deny default; add an IPv6 rule "
                "for SSH if you reach this host over IPv6" in text.splitlines(),
                "Apply did not warn that the deny default closes IPv6 INPUT")
    if kind == "docker":
        require(any(line.startswith("review: closure: ") and "container:" in line
                    for line in lines),
                "the review lists no closure of the unlabelled container")
    # The review is one block: nothing but warnings between its lines.
    first = next(i for i, line in enumerate(text.splitlines()) if line.startswith("review: "))
    last = max(i for i, line in enumerate(text.splitlines()) if line.startswith("review: "))
    between = [line for line in text.splitlines()[first:last + 1]
               if not line.startswith(("review: ", "warning: "))]
    require(not between, f"the review is interrupted: {between[:1]!r}")


def dry_run_report(path):
    report = as_dict(load(path), "the dry run's output")
    require(report.get("status") == "would_apply",
            f"the dry run's status: {report.get('status')!r}")
    require(report.get("plan_source") == "policy",
            f"the dry run did not plan the policy: {report.get('plan_source')!r}")
    require("confirmation_token" not in report and "transaction_id" not in report,
            "a dry run reports a transaction")
    checks = report.get("checks")
    require(isinstance(checks, list) and checks, "the dry run reports no check")
    names = [check.get("name") for check in checks if isinstance(check, dict)]
    require("policy_observation" in names, "the dry run did not observe the policy")
    require("bundle_current" in names, "the dry run did not check the bundle's currency")
    require(names.index("policy_observation") < names.index("bundle_current"),
            "the policy was observed after the bundle was read")
    require("nft_check" in names, "the dry run did not validate the change with nft --check")
    for check in checks:
        require(isinstance(check, dict) and check.get("status") in ("passed", "not_applicable"),
                f"a check did not pass: {check!r}")
    require(isinstance(report.get("operations_by_chain"), dict) and report["operations_by_chain"],
            "the dry run lists no operation by chain")


def listing_entries(path):
    document = as_dict(load(path), "the nft listing")
    entries = document.get("nftables")
    require(isinstance(entries, list), "the nft listing has no nftables array")
    return [as_dict(entry, "a listing entry") for entry in entries]


def owned_layout(path, kind):
    require(kind in HOOKS_BY_KIND, f"unknown scenario kind {kind!r}")
    chains = [entry["chain"] for entry in listing_entries(path) if "chain" in entry]
    hooks = {chain.get("hook") for chain in chains
             if chain.get("family") == "inet" and chain.get("table") == "manyfw"
             and chain.get("hook")}
    nat = {chain.get("hook") for chain in chains
           if chain.get("type") == "nat" and chain.get("table") == "manyfw"}
    require(hooks == HOOKS_BY_KIND[kind],
            f"the owned table's base chains hook {sorted(map(str, hooks))}, expected "
            f"{sorted(HOOKS_BY_KIND[kind])}")
    if kind == "bare":
        require(nat == {"prerouting", "postrouting"},
                f"the owned nat chains hook {sorted(map(str, nat))}")


def empty_ruleset(path):
    entries = listing_entries(path)
    others = [entry for entry in entries if set(entry) != {"metainfo"}]
    require(not others, f"the ruleset is not empty: {[sorted(entry) for entry in others]}")


def no_docker_bridge(path):
    links = load(path)
    require(isinstance(links, list), "the interface listing is not an array")
    for link in links:
        name = as_dict(link, "an interface").get("ifname")
        require(isinstance(name, str), "an interface has no name")
        require(name != "docker0" and not DOCKER_BRIDGE.fullmatch(name),
                f"a Docker bridge exists: {name}")


def empty_table_names(path):
    """`/proc/net/ip_tables_names` (or ip6): no iptables-legacy table is
    registered. An absent file (no legacy module) is an empty one."""
    text = read(path)
    names = [name for name in text.split() if name]
    require(not names, f"iptables-legacy tables are registered: {names!r}")


def empty_iptables(path):
    lines = [line for line in read(path).splitlines()
             if line.strip() and not line.startswith("#")]
    require(not lines, f"iptables-save is not empty: {lines[:3]!r}")


def no_probe_table(path):
    for entry in listing_entries(path):
        table = entry.get("table")
        if isinstance(table, dict) and isinstance(table.get("name"), str) \
                and PROBE_TABLE.fullmatch(table["name"]):
            raise Failure(f"a probe table remains: {table['name']}")


def tag_for(kind):
    require(kind in TAGS, f"unknown check-only kind {kind!r} (probe or owned)")
    return TAGS[kind]


def check_count(path, kind):
    tag = tag_for(kind)
    return sum(1 for line in read(path).splitlines() if line.startswith(tag))


def check_grew(kind, before, after):
    first, second = check_count(before, kind), check_count(after, kind)
    require(second > first,
            f"no {kind} check-only batch was archived ({first} before, {second} after)")


def records_unchanged(before, after):
    first, second = read(before), read(after)
    require(first == second, "the transaction or arm records changed")


def main(argv):
    commands = {
        "bare-plan": (bare_plan, 1), "docker-plan": (docker_plan, 2),
        "dry-run-report": (dry_run_report, 1), "empty-ruleset": (empty_ruleset, 1),
        "empty-iptables": (empty_iptables, 1), "no-probe-table": (no_probe_table, 1),
        "no-docker-bridge": (no_docker_bridge, 1),
        "owned-layout": (owned_layout, 2), "check-grew": (check_grew, 3),
        "records-unchanged": (records_unchanged, 2),
        "empty-table-names": (empty_table_names, 1),
    }
    try:
        if len(argv) == 4 and argv[1] == "check-count":
            print(check_count(argv[3], argv[2]))
            return 0
        if len(argv) in (3, 4) and argv[1] == "apply-review":
            apply_review(argv[2], sys.stdin.readline(), *argv[3:])
            return 0
        if len(argv) >= 3 and argv[1] == "apply-report" and len(argv) in (4, 5):
            apply_report(*argv[2:])
            return 0
        if len(argv) >= 2 and argv[1] in commands and len(argv) == 2 + commands[argv[1]][1]:
            commands[argv[1]][0](*argv[2:])
            return 0
    except Failure as failure:
        print(failure, file=sys.stderr)
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
