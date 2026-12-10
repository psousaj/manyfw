"""The judgements of the `observed-apply` shard (lib/observed-plan.py).

Synthetic evidence only: every case writes the JSON or text the guest would
have produced into a temporary directory and runs the helper as the suite does.
Each judgement is shown to pass on the evidence that proves its claim and to
fail on every way that evidence can be wrong or missing.
"""
import copy
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

HELPER = pathlib.Path(__file__).resolve().parents[1] / "lib" / "observed-plan.py"
BARE = ["forward", "input", "output", "postrouting", "prerouting"]
CONTAINER = "a" * 64


def run(*arguments):
    completed = subprocess.run([sys.executable, "-I", str(HELPER), *map(str, arguments)],
                               capture_output=True, text=True, check=False)
    return completed.returncode, completed.stdout, completed.stderr


def bare_bundle():
    defaults = [
        {"SetManagedDefault": {"path": "input", "family": family, "action": "Deny",
                               "managed_resource": f"manyfw-input-{short}"}}
        for family, short in (("ipv4", "v4"), ("ipv6", "v6"))
    ] + [
        {"SetManagedDefault": {"path": "forward", "family": family, "action": "Deny",
                               "managed_resource": None}}
        for family in ("ipv4", "ipv6")
    ]
    return {
        "input": {"backend": {"observation": {
            "owned_table": "absent", "hooks_without_foreign_chains": list(BARE)}}},
        "plan": {
            "applicability": "Applicable",
            "preconditions": {"hooks_without_foreign_chains": list(BARE),
                              "required_hooks": list(BARE)},
            "operations": defaults + [
                {"EnsureRule": {"path": "input", "family": "ipv4",
                                "rule_id": "obs-allowed-port"}},
                {"ConnectionState": {"path": "input", "family": "ipv4"}},
                {"ConnectionState": {"path": "input", "family": "ipv6"}},
                {"EnsureRule": {"path": "output", "rule_id": "obs-no-smtp"}},
                {"EnsureTranslation": {"nat_id": "obs-redirect",
                                       "managed_resource": "manyfw-dstnat-v4"}},
                {"EnsureTranslation": {"nat_id": "obs-masquerade",
                                       "managed_resource": "manyfw-srcnat-v4"}},
            ],
            "ownership": [{"resource": "manyfw-input-v4", "owner": "manyfw"}],
        },
    }


def docker_bundle():
    return {"input": {}, "plan": {
        "applicability": "Applicable",
        "operations": [
            {"EnsureRule": {"path": "forward", "rule_id": "obs-published-web",
                            "action": "Allow", "publication": "Nat"}},
            {"SetManagedDefault": {"path": "forward", "family": "ipv4", "action": "Deny"}},
            {"SetManagedDefault": {"path": "forward", "family": "ipv6", "action": "Deny"}},
        ],
        "forward_default_closures": [
            {"identity": "docker:issue51-web", "coverage": "reopened",
             "allowed_by": ["obs-published-web"]},
            {"identity": "container:" + CONTAINER, "coverage": "closed", "allowed_by": []},
        ],
    }}


def listing(*entries):
    return {"nftables": [{"metainfo": {"version": "1.1.1"}}, *entries]}


def base_chain(hook, nat=False, table="manyfw"):
    return {"chain": {"family": "inet", "table": table, "name": f"c-{hook}", "hook": hook,
                      "type": "nat" if nat else "filter", "prio": 0, "policy": "accept"}}


class HelperCase(unittest.TestCase):
    def setUp(self):
        self._directory = tempfile.TemporaryDirectory(prefix="manyfw-observed-test-")
        self.addCleanup(self._directory.cleanup)
        self.dir = pathlib.Path(self._directory.name)

    def write(self, name, value):
        path = self.dir / name
        path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
        return path

    def passes(self, *arguments):
        status, _, stderr = run(*arguments)
        self.assertEqual(status, 0, stderr)

    def fails(self, *arguments, reason=None):
        status, _, stderr = run(*arguments)
        self.assertEqual(status, 1, stderr)
        if reason:
            self.assertRegex(stderr, reason)


class BarePlanTests(HelperCase):
    def check(self, bundle):
        return self.write("plan.json", bundle)

    def test_the_bare_host_plan_is_accepted(self):
        self.passes("bare-plan", self.check(bare_bundle()))

    def test_every_way_the_claim_can_be_wrong_fails(self):
        def mutate(change):
            bundle = bare_bundle()
            change(bundle)
            return bundle
        for label, change, reason in (
            ("blocked", lambda b: b["plan"].update(applicability={"Blocked": {}}),
             "not applicable"),
            ("owned table present", lambda b: b["input"]["backend"]["observation"].update(
                owned_table={"verified": {"chains": []}}), "owned table"),
            ("a hook missing from the evidence",
             lambda b: b["input"]["backend"]["observation"].update(
                 hooks_without_foreign_chains=["input", "forward", "output", "prerouting"]),
             "every hook bare"),
            ("a hook missing from the plan's record",
             lambda b: b["plan"]["preconditions"].update(
                 hooks_without_foreign_chains=["input", "forward", "output"]), "record"),
            ("a hook not required",
             lambda b: b["plan"]["preconditions"].update(required_hooks=["input", "forward"]),
             "required hooks"),
            ("INPUT unnamed", lambda b: b["plan"].update(operations=[
                op for op in b["plan"]["operations"]
                if op.get("SetManagedDefault", {}).get("path") != "input"]), "INPUT"),
            ("no FORWARD default", lambda b: b["plan"].update(operations=[
                op for op in b["plan"]["operations"]
                if op.get("SetManagedDefault", {}).get("path") != "forward"]), "FORWARD"),
            ("an IPv6 INPUT rule the policy does not have", lambda b: b["plan"]["operations"].append(
                {"EnsureRule": {"path": "input", "family": "ipv6",
                                "rule_id": "obs-allowed-port-v6"}}), "IPv4 ones"),
            ("no IPv6 INPUT baseline", lambda b: b["plan"].update(operations=[
                op for op in b["plan"]["operations"]
                if not (op.get("ConnectionState", {}).get("path") == "input"
                        and op["ConnectionState"].get("family") == "ipv6")]),
             "both families"),
            ("only the IPv4 INPUT default", lambda b: b["plan"].update(operations=[
                op for op in b["plan"]["operations"]
                if not (op.get("SetManagedDefault", {}).get("path") == "input"
                        and op["SetManagedDefault"].get("family") == "ipv6")]),
             "named by the planner"),
            ("no OUTPUT rule", lambda b: b["plan"].update(operations=[
                op for op in b["plan"]["operations"]
                if op.get("EnsureRule", {}).get("path") != "output"]), "OUTPUT"),
            ("no srcnat", lambda b: b["plan"].update(operations=[
                op for op in b["plan"]["operations"]
                if op.get("EnsureTranslation", {}).get("managed_resource") != "manyfw-srcnat-v4"]),
             "NAT"),
            ("ownership unresolved", lambda b: b["plan"].update(ownership=[]), "its own"),
        ):
            with self.subTest(label):
                self.fails("bare-plan", self.check(mutate(change)), reason=reason)

    def test_unusable_evidence_proves_nothing(self):
        self.fails("bare-plan", self.dir / "missing.json", reason="unusable evidence")
        self.fails("bare-plan", self.write("bad.json", "{"), reason="unusable evidence")
        self.fails("bare-plan", self.write("array.json", "[]"), reason="not an object")


class DockerPlanTests(HelperCase):
    def test_the_docker_plan_is_accepted(self):
        path = self.write("plan.json", docker_bundle())
        self.passes("docker-plan", path, CONTAINER)
        # A closure may carry a prefix of the ID, or the full ID of a shorter one.
        self.passes("docker-plan", path, CONTAINER[:12])
        bundle = docker_bundle()
        bundle["plan"]["forward_default_closures"][1]["identity"] = "container:" + CONTAINER[:12]
        self.passes("docker-plan", self.write("short.json", bundle), CONTAINER)

    def test_every_way_the_claim_can_be_wrong_fails(self):
        def mutate(change):
            bundle = docker_bundle()
            change(bundle["plan"])
            return self.write("plan.json", bundle)
        for label, change, reason in (
            ("blocked", lambda p: p.update(applicability={"Blocked": {}}), "not applicable"),
            ("no closures", lambda p: p.update(forward_default_closures=[]), "closes"),
            ("the container is not listed", lambda p: p["forward_default_closures"].pop(1),
             "unlabelled container"),
            ("listed by another ID", lambda p: p["forward_default_closures"][1].update(
                identity="container:" + "b" * 64), "unlabelled container"),
            ("listed with a name", lambda p: p["forward_default_closures"][1].update(
                identity="docker:other"), "unlabelled container"),
            ("not closed", lambda p: p["forward_default_closures"][1].update(coverage="reopened"),
             "not closed"),
            ("reopened by a rule", lambda p: p["forward_default_closures"][1].update(
                allowed_by=["obs-published-web"]), "reopens"),
            ("the service not reopened", lambda p: p["forward_default_closures"][0].update(
                coverage="closed", allowed_by=[]), "not reopened"),
            ("the service reopened by another rule", lambda p: p["forward_default_closures"][0]
             .update(allowed_by=["other"]), "not reopened"),
            ("the allow does not rest on a verified DNAT", lambda p: p["operations"][0].update(
                EnsureRule={"path": "forward", "rule_id": "obs-published-web", "action": "Allow",
                            "publication": {"Unknown": "dnat unverified"}}), "DNAT"),
            ("no FORWARD allow", lambda p: p["operations"].pop(0), "FORWARD allow"),
            ("no deny default", lambda p: p["operations"].pop(2), "deny default"),
        ):
            with self.subTest(label):
                self.fails("docker-plan", mutate(change), CONTAINER, reason=reason)


class ApplyReportTests(HelperCase):
    def report(self, kind="bare"):
        chains = {"bare": ["input", "forward", "output", "dstnat", "srcnat"],
                  "docker": ["input", "forward"]}[kind]
        report = {"status": "awaiting_confirmation", "transaction_id": "mfw-1",
                  "plan_source": "policy",
                  "confirm_instructions": "confirm only from a NEW connection (ControlMaster=no)",
                  "operations_by_chain": {chain: ["rule x"] for chain in chains}}
        if kind == "docker":
            report["forward_default_closures"] = docker_bundle()["plan"]["forward_default_closures"]
        return report

    def test_a_report_for_a_policy_is_accepted(self):
        self.passes("apply-report", self.write("b.json", self.report()), "bare")
        self.passes("apply-report", self.write("d.json", self.report("docker")), "docker", CONTAINER)

    def test_every_way_the_claim_can_be_wrong_fails(self):
        for label, change, reason in (
            ("a bundle, not a policy", lambda r: r.update(plan_source="bundle"), "policy"),
            ("no plan source", lambda r: r.pop("plan_source"), "policy"),
            ("not awaiting confirmation", lambda r: r.update(status="applied"), "status"),
            ("no transaction", lambda r: r.pop("transaction_id"), "transaction"),
            ("no confirm instructions", lambda r: r.pop("confirm_instructions"),
             "new connection"),
            ("a chain missing", lambda r: r["operations_by_chain"].pop("output"), "operations_by_chain"),
            ("another chain", lambda r: r["operations_by_chain"].update(extra=["x"]),
             "operations_by_chain"),
            ("a chain with no operation", lambda r: r["operations_by_chain"].update(input=[]),
             "no operation"),
        ):
            with self.subTest(label):
                report = self.report()
                change(report)
                self.fails("apply-report", self.write("r.json", report), "bare", reason=reason)
        for label, change in (
            ("the container not listed", lambda r: r["forward_default_closures"].pop(1)),
            ("the container not closed",
             lambda r: r["forward_default_closures"][1].update(coverage="reopened")),
            ("no closures", lambda r: r.pop("forward_default_closures")),
        ):
            with self.subTest(label):
                report = self.report("docker")
                change(report)
                self.fails("apply-report", self.write("r.json", report), "docker", CONTAINER)
        self.fails("apply-report", self.write("r.json", self.report()), "other")
        self.fails("apply-report", self.write("r.json", self.report("docker")), "docker")


class DryRunReportTests(HelperCase):
    def report(self):
        names = ["experimental_opt_in", "apply_environment", "bundle_readable",
                 "policy_observation", "bundle_current", "nft_check"]
        return {"status": "would_apply", "plan_source": "policy",
                "checks": [{"name": name, "status": "passed"} for name in names]
                + [{"name": "forward_targets", "status": "not_applicable"}],
                "operations_by_chain": {"input": ["rule x"]}}

    def test_a_read_only_dry_run_is_accepted(self):
        self.passes("dry-run-report", self.write("r.json", self.report()))

    def test_every_way_the_claim_can_be_wrong_fails(self):
        def reorder(report):
            names = [check["name"] for check in report["checks"]]
            a, b = names.index("policy_observation"), names.index("bundle_current")
            report["checks"][a], report["checks"][b] = report["checks"][b], report["checks"][a]
        for label, change in (
            ("a refusal", lambda r: r.update(status="error")),
            ("a bundle", lambda r: r.update(plan_source="bundle")),
            ("a token", lambda r: r.update(confirmation_token="t")),
            ("a transaction", lambda r: r.update(transaction_id="mfw-1")),
            ("no checks", lambda r: r.update(checks=[])),
            ("no observation", lambda r: r.update(checks=[
                c for c in r["checks"] if c["name"] != "policy_observation"])),
            ("observed after the bundle", reorder),
            ("no nft --check", lambda r: r.update(checks=[
                c for c in r["checks"] if c["name"] != "nft_check"])),
            ("a failed check", lambda r: r["checks"][0].update(status="failed")),
            ("no operations", lambda r: r.update(operations_by_chain={})),
        ):
            with self.subTest(label):
                report = self.report()
                change(report)
                self.fails("dry-run-report", self.write("r.json", report))


class LayoutAndStateTests(HelperCase):
    def test_the_owned_layout_names_exactly_the_hooks_the_policy_needs(self):
        bare = listing(*[base_chain(hook) for hook in ("input", "forward", "output")],
                       base_chain("prerouting", nat=True), base_chain("postrouting", nat=True))
        self.passes("owned-layout", self.write("bare.json", bare), "bare")
        docker = listing(base_chain("input"), base_chain("forward"))
        self.passes("owned-layout", self.write("docker.json", docker), "docker")
        self.fails("owned-layout", self.write("d.json", docker), "bare", reason="hook")
        self.fails("owned-layout", self.write("b.json", bare), "docker", reason="hook")
        # A filter chain on a nat hook is no nat chain; a foreign table's chains do not count.
        filter_nat = listing(*[base_chain(hook) for hook in
                               ("input", "forward", "output", "prerouting", "postrouting")])
        self.fails("owned-layout", self.write("f.json", filter_nat), "bare", reason="nat chains")
        foreign = listing(base_chain("input", table="filter"), base_chain("forward"))
        self.fails("owned-layout", self.write("x.json", foreign), "docker", reason="hook")
        self.fails("owned-layout", self.write("d2.json", docker), "other")

    def test_an_empty_ruleset_has_only_its_metainfo(self):
        self.passes("empty-ruleset", self.write("e.json", listing()))
        self.fails("empty-ruleset", self.write("t.json", listing(
            {"table": {"family": "inet", "name": "manyfw"}})), reason="not empty")
        self.fails("empty-ruleset", self.write("c.json", listing(base_chain("input"))))
        self.fails("empty-ruleset", self.write("n.json", {"nftables": "x"}))

    def test_empty_iptables_is_comments_and_blank_lines_only(self):
        self.passes("empty-iptables", self.write("a.txt", ""))
        self.passes("empty-iptables", self.write("b.txt", "# Generated by x\n\n# Completed on y\n"))
        for dump in ("*filter\nCOMMIT\n", ":INPUT ACCEPT [0:0]\n", "-A INPUT -j DROP\n",
                     "# c\n*nat\n"):
            with self.subTest(dump):
                self.fails("empty-iptables", self.write("d.txt", dump), reason="not empty")

    def test_no_docker_bridge_among_the_interfaces(self):
        link = lambda name: {"ifname": name}
        self.passes("no-docker-bridge", self.write("ok.json", [link("lo"), link("eth0"),
                                                               link("mfw-host")]))
        for name in ("docker0", "br-0123456789ab"):
            with self.subTest(name):
                self.fails("no-docker-bridge", self.write("b.json", [link("lo"), link(name)]),
                           reason="Docker bridge")
        # Other bridges are not Docker's.
        self.passes("no-docker-bridge", self.write("o.json", [link("br0"), link("br-lan"),
                                                              link("br-0123456789abc")]))
        self.fails("no-docker-bridge", self.write("n.json", [{"x": 1}]))
        self.fails("no-docker-bridge", self.write("m.json", {"ifname": "lo"}))

    def test_no_probe_table_remains(self):
        self.passes("no-probe-table", self.write("a.json", listing(
            {"table": {"family": "inet", "name": "manyfw"}},
            {"table": {"family": "ip", "name": "nat"}})))
        for name in ("manyfw_probe_1", "manyfw_probe_4242"):
            with self.subTest(name):
                self.fails("no-probe-table", self.write("b.json", listing(
                    {"table": {"family": "inet", "name": name}})), reason="probe table remains")
        # A table that merely resembles the probe's is not the probe's.
        self.passes("no-probe-table", self.write("c.json", listing(
            {"table": {"family": "inet", "name": "manyfw_probe_x"}})))

    def test_records_must_be_identical(self):
        a = self.write("a.txt", "abc  transactions/x.json\n")
        self.passes("records-unchanged", a, self.write("b.txt", "abc  transactions/x.json\n"))
        self.fails("records-unchanged", a, self.write("c.txt", "abd  transactions/x.json\n"))
        self.fails("records-unchanged", a, self.write("d.txt", ""))
        self.fails("records-unchanged", a, self.dir / "missing.txt", reason="unusable evidence")


class CheckBatchCountTests(HelperCase):
    ARCHIVE = ("CHECK-PROBE {\"nftables\":[1]}\n{\"nftables\":[2]}\n"
               "CHECK-OWNED {\"nftables\":[3]}\nCHECK-PROBE {\"nftables\":[4]}\n"
               "CHECK-ONLY {\"nftables\":[5]}\n x CHECK-PROBE\n")

    def test_the_tags_are_counted_apart(self):
        archive = self.write("a.txt", self.ARCHIVE)
        self.assertEqual(run("check-count", "probe", archive)[1].strip(), "2")
        self.assertEqual(run("check-count", "owned", archive)[1].strip(), "1")
        self.fails("check-count", "other", archive, reason="unknown check-only kind")
        self.fails("check-count", "probe", self.dir / "missing.txt")

    def test_growth_is_required_of_the_named_kind(self):
        before = self.write("b.txt", "CHECK-PROBE {}\n")
        both = self.write("c.txt", "CHECK-PROBE {}\nCHECK-PROBE {}\nCHECK-OWNED {}\n")
        probes_only = self.write("d.txt", "CHECK-PROBE {}\nCHECK-PROBE {}\n")
        self.passes("check-grew", "probe", before, both)
        self.passes("check-grew", "owned", before, both)
        self.passes("check-grew", "probe", before, probes_only)
        self.fails("check-grew", "owned", before, probes_only, reason="no owned")
        self.fails("check-grew", "probe", both, both, reason="no probe")
        self.fails("check-grew", "probe", both, before)


class ContainerIdTests(HelperCase):
    def plan(self, identity):
        bundle = docker_bundle()
        bundle["plan"]["forward_default_closures"][1]["identity"] = identity
        return self.write("plan.json", bundle)

    def test_only_hex_ids_of_at_least_twelve_characters_identify_a_container(self):
        self.passes("docker-plan", self.plan("container:" + CONTAINER[:12]), CONTAINER)
        self.passes("docker-plan", self.plan("container:" + CONTAINER), CONTAINER[:12])
        for label, identity, container in (
            ("an eleven-character prefix", "container:" + CONTAINER[:11], CONTAINER),
            ("a one-character prefix", "container:a", CONTAINER),
            ("an empty id", "container:", CONTAINER),
            ("a short container argument", "container:" + CONTAINER, CONTAINER[:11]),
            ("an empty container argument", "container:" + CONTAINER, ""),
            ("uppercase", "container:" + CONTAINER[:12].upper(), CONTAINER),
            ("not hex", "container:" + "g" * 12, "g" * 64),
            ("a different id", "container:" + "b" * 12, CONTAINER),
        ):
            with self.subTest(label):
                self.fails("docker-plan", self.plan(identity), container)


class ReviewAndTableNameTests(HelperCase):
    TOKEN = "tok-0123456789abcdef"

    def review(self, text, token=None, kind="bare"):
        path = self.write("apply.stderr", text)
        completed = subprocess.run(
            [sys.executable, "-I", str(HELPER), "apply-review", str(path), kind],
            input=(token or self.TOKEN) + "\n", capture_output=True, text=True, check=False)
        return completed.returncode, completed.stderr

    GOOD = ("review: Apply observed this host and planned the policy; nothing has changed yet\n"
            "review: input: rule obs-allowed-port: allow (Ipv4)\n"
            "review: output: rule obs-no-smtp: deny (Ipv4)\n"
            "review: confirm: confirm only from a NEW connection opened after Apply\n"
            "review: closure: container:0123456789ab tcp 0.0.0.0:18083 closed\n"
            "warning: a warning\n"
            "warning: IPv6 INPUT is closed by the deny default; add an IPv6 rule for SSH if you "
            "reach this host over IPv6\n")

    def test_the_review_precedes_the_token_and_holds_none(self):
        self.assertEqual(self.review(self.GOOD)[0], 0, self.review(self.GOOD)[1])
        self.assertEqual(self.review(self.GOOD, kind="docker")[0], 0)
        for label, text, kind, reason in (
            ("no review", "warning: a warning\n", "bare", "no review"),
            ("the token leaked", self.GOOD + self.TOKEN + "\n", "bare", "token"),
            ("the token inside a line", self.GOOD.replace("a warning", self.TOKEN), "bare",
             "token"),
            ("another header", self.GOOD.replace("Apply observed", "Apply did"), "bare",
             "header"),
            ("no INPUT line", self.GOOD.replace("review: input:", "review: x:"), "bare", "INPUT"),
            ("no OUTPUT line", self.GOOD.replace("review: output:", "review: x:"), "bare",
             "OUTPUT"),
            ("no closure", self.GOOD.replace("review: closure:", "review: x:"), "docker",
             "closure"),
            ("the closure of another container",
             self.GOOD.replace("container:", "docker:"), "docker", "closure"),
            ("interrupted", self.GOOD.replace("review: output:", "oops\nreview: output:"),
             "bare", "interrupted"),
            ("no confirm-from-a-new-connection line",
             self.GOOD.replace("review: confirm:", "review: x:"), "bare", "new connection"),
            ("no IPv6 warning", self.GOOD.replace("IPv6 INPUT is closed", "something else"),
             "bare", "IPv6 INPUT"),
        ):
            with self.subTest(label):
                status, stderr = self.review(text, kind=kind)
                self.assertEqual(status, 1, stderr)
                self.assertRegex(stderr, reason)
        # No usable token to look for proves nothing.
        status, stderr = self.review(self.GOOD, token="x")
        self.assertEqual(status, 1, stderr)

    def test_the_legacy_table_names_files_are_empty_or_absent(self):
        for text in ("", "\n", "  \n\n"):
            self.passes("empty-table-names", self.write("t.txt", text))
        for text in ("filter\n", "filter\nnat\n", "raw"):
            self.fails("empty-table-names", self.write("t.txt", text), reason="registered")
        self.fails("empty-table-names", self.dir / "missing.txt", reason="unusable evidence")


class DryRunOrderTests(HelperCase):
    def test_a_report_without_the_bundle_check_fails_clearly(self):
        names = ["policy_observation", "nft_check"]
        report = {"status": "would_apply", "plan_source": "policy",
                  "checks": [{"name": name, "status": "passed"} for name in names],
                  "operations_by_chain": {"input": ["x"]}}
        status, _, stderr = run("dry-run-report", self.write("r.json", report))
        self.assertEqual(status, 1)
        self.assertIn("bundle's currency", stderr)
        self.assertNotIn("Traceback", stderr)


class UsageTests(HelperCase):
    def test_an_unknown_or_malformed_command_is_a_usage_error(self):
        for arguments in ((), ("frobnicate",), ("bare-plan",), ("bare-plan", "a", "b"),
                          ("apply-report", "x"), ("check-count", "probe")):
            with self.subTest(arguments):
                self.assertEqual(run(*arguments)[0], 2)


class SuiteContractTests(unittest.TestCase):
    """The suite and the library drive the helper as this file tests it."""

    KVM = HELPER.parents[1]

    def test_the_scenario_library_uses_no_harness_bundle_builder(self):
        library = (self.KVM / "lib" / "observed-apply.sh").read_text(encoding="utf-8")
        code = "\n".join(line for line in library.splitlines() if not line.lstrip().startswith("#"))
        for builder in ("docker-forward-bundle", "input-apply-bundle", "nat-bundle",
                        "output-deny-bundle", "docker-source-bundle", "manyfw plan --input",
                        "--diagnostic-input", "manyfw bind", "apply_plan /tmp/observed"):
            self.assertNotIn(builder, code, builder)
        # The product observes the host: a policy file to plan and Apply.
        self.assertIn('manyfw plan -f "$policy" --observe', code)
        self.assertIn('manyfw apply -f "$policy" --experimental', code)
        self.assertIn("--dry-run", code)

    def test_every_judgement_command_is_used_and_every_used_command_exists(self):
        import re
        library = (self.KVM / "lib" / "observed-apply.sh").read_text(encoding="utf-8")
        suite = (self.KVM / "suites" / "production-recovery.sh").read_text(encoding="utf-8")
        helper = HELPER.read_text(encoding="utf-8")
        documented = set(re.findall(r"(?m)^  ([a-z]+(?:-[a-z]+)+) ", helper.split('"""')[1]))
        self.assertTrue({"bare-plan", "docker-plan", "apply-report", "dry-run-report",
                         "owned-layout", "empty-ruleset", "empty-iptables", "no-docker-bridge",
                         "no-probe-table", "check-count", "check-grew", "records-unchanged",
                         "empty-table-names", "apply-review"}
                        <= documented, documented)
        used = set(re.findall(r'\boa_expect "[^"]*" ([a-z]+(?:-[a-z]+)+)', library))
        used |= set(re.findall(r'"(empty-[a-z-]+|no-docker-bridge) \$evidence', library))
        used |= set(re.findall(r'"\$oa_plan_helper" ([a-z]+(?:-[a-z]+)+)', library))
        used |= set(re.findall(r'observed-plan\.py" ([a-z]+(?:-[a-z]+)+)', suite))
        self.assertLessEqual(used, documented, used - documented)
        self.assertEqual(documented - used, set(), "a command nothing runs")

    def test_the_bare_host_policy_is_ipv4_only_and_ipv6_is_probed_closed(self):
        # Owner decision, 2026-12-09: a deny default closes INPUT for both
        # families, so the policy deliberately names IPv4 sources only and the
        # plan is judged on the IPv6 INPUT default and baseline it still
        # gets; the packet checks prove the IPv6 SYNs are dropped.
        library = (self.KVM / "lib" / "observed-apply.sh").read_text(encoding="utf-8")
        bare = library[library.index("oa_bare_policy() {"):]
        bare = bare[:bare.index("\n}\n")]
        self.assertNotIn("2001:db8", bare)
        priorities = re.findall(r"\[\[rules\]\].*?priority = (\d+)", bare)
        self.assertEqual(len(priorities), len(set(priorities)), priorities)
        self.assertIn("oa_host_address_v6=2001:db8:51::1", library)
        policy_a = library[library.index("oa_assert_policy_a() {"):]
        policy_a = policy_a[:policy_a.index("\n}\n")]
        self.assertEqual(policy_a.count("oa_connect_expect dropped"), 2)
        self.assertIn('"$oa_host_address_v6"', policy_a)
        opened = library[library.index("oa_assert_open() {"):]
        opened = opened[:opened.index("\n}\n")]
        self.assertIn("oa_connect_expect refused", opened)
        helper = HELPER.read_text(encoding="utf-8")
        self.assertIn('{"ipv4", "ipv6"}', helper)

    def test_each_scenario_asserts_its_precondition_before_it_acts(self):
        library = (self.KVM / "lib" / "observed-apply.sh").read_text(encoding="utf-8")
        import re
        for scenario, precondition in (
            ("observed_plan_bare_host_scenario", "oa_ensure_bare_host"),
            ("observed_apply_bare_host_scenario", "oa_ensure_bare_host"),
            ("observed_plan_dry_run_scenario", "oa_ensure_confirmed_policy"),
            ("observed_apply_docker_scenario", "oa_ensure_docker"),
        ):
            body = library[library.index(f"{scenario}() {{"):]
            body = body[:body.index("\n}\n")]
            self.assertIn(precondition, body, scenario)
            first_action = min(body.index(action) for action in
                               ("manyfw plan", "manyfw apply") if action in body)
            self.assertLess(body.index(precondition), first_action, scenario)
        # The bare host is asserted, and established only when it is not one.
        ensure = library[library.index("oa_ensure_bare_host() {"):]
        ensure = ensure[:ensure.index("\n}\n")]
        self.assertIn("oa_bare_problem", ensure)
        self.assertIn("oa_make_bare_host", ensure)
        self.assertRegex(ensure, r"die .*not a bare host")
        make = library[library.index("oa_make_bare_host() {"):]
        make = make[:make.index("\n}\n")]
        self.assertIn("systemctl disable --now docker.service docker.socket", make)
        self.assertIn("reboot_guest", make)
        self.assertTrue(re.search(r"boot_id", make))


if __name__ == "__main__":
    unittest.main()
