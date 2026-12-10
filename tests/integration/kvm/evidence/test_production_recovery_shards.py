"""The production recovery shard plan against the suite, the workflow and the docs.

Offline: nothing here runs a guest. The plan (lib/production_recovery_shards.py)
is read by the suite, the workflow matrix and the acceptance gate, so these
tests pin that the three agree with each other and with the suite's own list of
critical scenarios.
"""
import ast
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import unittest

KVM = pathlib.Path(__file__).resolve().parents[1]
ROOT = KVM.parents[2]
PLAN_PATH = KVM / 'lib' / 'production_recovery_shards.py'
SUITE = KVM / 'suites' / 'production-recovery.sh'

spec = importlib.util.spec_from_file_location('production_recovery_shards', PLAN_PATH)
plan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plan)


def suite_text():
    return SUITE.read_text(encoding='utf-8')


def suite_critical():
    text = suite_text()
    start = text.index('critical = [')
    body = text[start + len('critical = '):text.index(']\n', start) + 1]
    return ast.literal_eval('\n'.join(line.split('#', 1)[0] for line in body.splitlines()))


class ShardPlanTests(unittest.TestCase):
    def test_shards_partition_the_suites_critical_scenarios(self):
        owned = [name for shard in plan.SHARDS.values() for name in shard['scenarios']]
        self.assertEqual(len(owned), len(set(owned)), 'a scenario is owned by two shards')
        self.assertEqual(set(owned) & set(plan.COMMON), set())
        self.assertEqual(set(owned) | set(plan.COMMON), set(suite_critical()))
        self.assertEqual(sorted(plan.all_scenarios()), sorted(suite_critical()))
        for name, shard in plan.SHARDS.items():
            self.assertTrue(shard['scenarios'], name)
            self.assertEqual(len(shard['scenarios']), len(set(shard['scenarios'])), name)

    def test_every_guard_of_the_suite_is_a_planned_stage_and_in_plan_order(self):
        text = suite_text()
        guards = re.findall(r'(?m)^\s*if stage_selected ([a-z0-9-]+)(?:;| \|\|)', text)
        self.assertEqual(set(guards), set(plan.STAGES))
        # `issue55-docker || managers` guards one shared computation: that
        # guard names two stages, so compare the first occurrence of each.
        first = list(dict.fromkeys(guards))
        self.assertEqual(first, [stage for stage in plan.STAGES if stage in first])
        for shard in plan.SHARDS:
            stages = plan.stages(shard)
            self.assertEqual(stages, [stage for stage in plan.STAGES if stage in stages],
                             f'{shard} lists its stages out of the suite order')

    def test_every_stage_runs_in_exactly_the_shards_that_need_it(self):
        run = {stage for shard in plan.SHARDS for stage in plan.stages(shard)}
        self.assertEqual(run, set(plan.STAGES))
        # Each real stage runs once across the shards, except the ones that
        # exist to set a shard up (the baseline plan, Docker's native mode).
        for stage in plan.STAGES:
            if stage in ('shard-baseline', plan.NATIVE_MODE):
                continue
            owners = [shard for shard in plan.SHARDS if stage in plan.stages(shard)]
            self.assertEqual(len(owners), 1, f'{stage} runs in {owners}')

    def test_each_shard_starts_from_the_confirmed_baseline_the_monolith_leaves(self):
        for shard in plan.SHARDS:
            stages = plan.stages(shard)
            if shard == 'observed-apply':
                # Starts from a bare host, which its scenarios establish.
                self.assertNotIn('shard-baseline', stages)
                continue
            self.assertEqual('baseline' in stages, 'shard-baseline' not in stages, shard)
            if 'baseline' not in stages:
                self.assertEqual(stages[0], 'shard-baseline')
        # The unsharded run is the suite as it always was: every stage, no
        # per-shard baseline.
        self.assertEqual(plan.stages(plan.ALL),
                         [stage for stage in plan.STAGES if stage != 'shard-baseline'])
        self.assertEqual(sorted(plan.scenarios(plan.ALL)), sorted(suite_critical()))

    def test_docker_native_mode_stages_are_bracketed_in_their_shard(self):
        for shard in plan.SHARDS:
            stages = set(plan.stages(shard))
            if stages & plan.NATIVE_STAGES:
                self.assertIn(plan.NATIVE_MODE, stages, shard)
        owners = [shard for shard, entry in plan.SHARDS.items()
                  if 'docker_native_nftables' in entry['scenarios']]
        self.assertEqual(len(owners), 1)
        self.assertIn(plan.NATIVE_MODE, plan.stages(owners[0]))

    def test_rollback_timeliness_is_owned_by_the_shard_that_ran_both_timeouts(self):
        owners = [shard for shard, entry in plan.SHARDS.items()
                  if 'rollback_timeliness' in entry['scenarios']]
        self.assertEqual(len(owners), 1)
        self.assertLessEqual({'native-timeout', 'iptables-timeout'}, set(plan.stages(owners[0])))
        # The per-mode timeout marks follow their stages.
        for mark, stage in (('docker_forward_timeout_rollback_nftables', 'native-timeout'),
                            ('docker_forward_timeout_rollback_iptables', 'iptables-timeout')):
            self.assertIn(mark, plan.SHARDS[owners[0]]['scenarios'])
            self.assertIn(stage, plan.stages(owners[0]))

    def test_marks_the_suite_emits_for_a_stage_belong_to_its_shard(self):
        # Marks emitted directly under a stage guard of the suite.
        text = suite_text()
        guard = re.compile(r'(?m)^([ \t]*)if stage_selected ([a-z0-9-]+); then\n')
        by_stage = {}
        for match in guard.finditer(text):
            indent, stage = match.group(1), match.group(2)
            end = re.compile(rf'(?m)^{indent}fi$').search(text, match.end())
            body = text[match.end():end.start()]
            by_stage[stage] = set(re.findall(r'(?m)^\s*mark ([a-z0-9_]+) Passed$', body))
        for stage, marks in by_stage.items():
            if stage in ('shard-baseline', plan.NATIVE_MODE) or not marks:
                continue
            owners = [shard for shard, entry in plan.SHARDS.items() if stage in plan.stages(shard)]
            self.assertEqual(len(owners), 1, stage)
            self.assertLessEqual(marks, set(plan.SHARDS[owners[0]]['scenarios']), stage)

    def test_observed_apply_starts_bare_and_brackets_its_native_stage(self):
        stages = plan.stages('observed-apply')
        # No per-shard baseline: its bare-host scenarios need an empty ruleset
        # (which they establish and assert themselves), not a confirmed plan.
        self.assertNotIn('shard-baseline', stages)
        self.assertNotIn('baseline', stages)
        self.assertEqual(stages, ['native-mode', 'native-observed-apply', 'observed-apply'])
        # The native stage lives in the bracket (so its guard sits with the
        # other native stages); the other one is appended at the end of the suite.
        self.assertIn('native-observed-apply', plan.NATIVE_STAGES)
        self.assertEqual(plan.STAGES[-1], 'observed-apply')
        self.assertLess(plan.STAGES.index('native-v2-forward'),
                        plan.STAGES.index('native-observed-apply'))
        self.assertLess(plan.STAGES.index('native-observed-apply'),
                        plan.STAGES.index('iptables-ip-change'))
        # Its native mark is the nftables one, and `docker_native_nftables`
        # stays owned by the shard that always owned it.
        self.assertIn('observed_apply_docker_published_allow_nftables',
                      plan.SHARDS['observed-apply']['scenarios'])
        self.assertNotIn('docker_native_nftables', plan.SHARDS['observed-apply']['scenarios'])
        self.assertEqual(len(plan.SHARDS['observed-apply']['scenarios']), 5)

    def test_matrix_expands_only_the_production_recovery_suite(self):
        jobs = plan.matrix(['planner', 'production-recovery', 'planner'])
        self.assertEqual([job['job'] for job in jobs],
                         sorted(['planner'] + [f'production-recovery-{s}' for s in plan.SHARDS]))
        for job in jobs:
            self.assertRegex(job['job'], r'^[a-z0-9-]+$')
            self.assertEqual(job['shard'] == '', job['suite'] != 'production-recovery')
        self.assertEqual(plan.matrix([]), [])
        self.assertEqual(len({job['job'] for job in jobs}), len(jobs))

    def test_the_command_line_serves_the_suite_and_the_workflow(self):
        def run(*arguments):
            return subprocess.run([sys.executable, '-B', str(PLAN_PATH), *arguments],
                                  capture_output=True, text=True, check=False)
        self.assertEqual(run('names').stdout.split(), list(plan.SHARDS))
        self.assertEqual(run('stages', 'core').stdout.split(), list(plan.SHARDS['core']['stages']))
        self.assertEqual(run('scenarios', 'core').stdout.split(),
                         list(plan.SHARDS['core']['scenarios']) + list(plan.COMMON))
        self.assertEqual(run('stages', 'all').stdout.split(), plan.stages('all'))
        self.assertEqual(json.loads(run('matrix', 'production-recovery').stdout),
                         plan.matrix(['production-recovery']))
        for bad in (('stages', 'nope'), ('scenarios', 'nope'), ('frobnicate',), ()):
            self.assertNotEqual(run(*bad).returncode, 0, bad)

    def test_the_suites_stage_and_ownership_guards_behave(self):
        text = suite_text()
        guards = '\n'.join(re.findall(
            r'(?m)^(?:stage_selected|shard_owns)\(\) \{.*\}$', text))
        self.assertEqual(guards.count('\n'), 1, guards)
        script = (guards + '\nrecovery_shard_stages=$(printf "%s\\n" core docker-forward-rollback)'
                  '\nrecovery_shard_scenarios=$(printf "%s\\n" a_mark b_mark)'
                  '\nstage_selected core && ! stage_selected cor && ! stage_selected "" '
                  '&& shard_owns b_mark && ! shard_owns b_ma && ! shard_owns a_mark_x')
        result = subprocess.run(['bash', '-c', script], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_run_suite_passes_only_known_shards_to_the_production_suite(self):
        run_suite = (KVM / 'run-suite.sh').read_text(encoding='utf-8')
        self.assertIn('export MANYFW_RECOVERY_SHARD=$2', run_suite)
        self.assertIn('[[ "$suite" == production-recovery ]] || usage', run_suite)
        self.assertIn('production_recovery_shards.py" stages "$2"', run_suite)
        # The suite reads the same variable, with the whole suite as default.
        self.assertIn('recovery_shard=${MANYFW_RECOVERY_SHARD:-all}', suite_text())
        for args in (('planner', 'core'), ('production-recovery', 'bogus'), ('production-recovery', 'a', 'b')):
            result = subprocess.run(['bash', str(KVM / 'run-suite.sh'), *args],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 2, (args, result.stderr))
            self.assertIn('Usage', result.stderr)

    def test_the_docs_describe_every_shard_and_how_evidence_is_assembled(self):
        matrix = (ROOT / 'docs' / 'TEST-MATRIX.md').read_text(encoding='utf-8')
        ci = (ROOT / 'docs' / 'CI-CD.md').read_text(encoding='utf-8')
        for shard in plan.SHARDS:
            self.assertIn(f'| `{shard}` |', matrix, shard)
        for text in (matrix, ci):
            self.assertIn('kvm-evidence-production-recovery-<shard>-<sha>', text)
            self.assertIn('--recovery-only --expected-commit', text)
        self.assertIn('kvm-production-recovery-evidence', ci)
        self.assertIn('production_recovery_shards.py', ci)

    def test_the_gate_reports_only_the_marks_a_shard_owns(self):
        text = suite_text()
        self.assertIn('shard, owned = sys.argv[5], set(sys.argv[6].split())', text)
        self.assertIn('if scenario in owned}', text)
        self.assertIn('"shard": shard', text)
        self.assertIn('printf \'recovery_shard=%s\\n\' "$recovery_shard"', text)


if __name__ == '__main__':
    unittest.main()
