"""Runs the guest-listing assertions of lib/v2-docker-source.sh on synthetic nft JSON.

The assertions are Python heredocs inside shell functions, so they only ever ran
in a KVM guest. KVM run 48343305521 crashed in `v2_src_assert_owned_layout` with
`TypeError: cannot use 'dict' as a dict key`: a rule match whose `right` is a
JSON object (a set, a prefix, ...) was looked up in a dict of set references.
These tests execute the real heredoc against listings that contain such matches,
and against broken layouts it must still refuse.
"""
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

LIBRARY = pathlib.Path(__file__).resolve().parents[1] / 'lib' / 'v2-docker-source.sh'
PAIR = ('docker_src_0123456789abcdef_v4_a', 'docker_src_0123456789abcdef_v4_b')
BRIDGE_EXCLUSION = {'set': ['docker0', 'br-0123456789ab']}


def heredoc(function):
    """The Python program of the heredoc inside shell function `function`."""
    text = LIBRARY.read_text(encoding='utf-8')
    body = text[text.index(f'{function}() {{'):]
    match = re.search(r"<<'PY'(?:[^\n]*\\\n)*[^\n]*\n(.*?)\nPY\n", body, re.S)
    assert match, function
    return match.group(1)


def owned_set(name, **changes):
    entry = {'family': 'inet', 'table': 'manyfw', 'name': name, 'type': 'ipv4_addr',
             'flags': ['timeout'], 'timeout': 30}
    entry.update(changes)
    return {'set': entry}


def match(left, right, op='=='):
    return {'match': {'op': op, 'left': left, 'right': right}}


def source_rule(chain, name, exclusion=BRIDGE_EXCLUSION, with_object_rights=True):
    expr = [match({'meta': {'key': 'iifname'}}, 'mfw-src0')]
    if with_object_rights:
        # Object-valued rights before and after the set reference, as nft
        # lists a prefix and an interface set.
        expr.append(match({'payload': {'protocol': 'ip', 'field': 'daddr'}},
                          {'prefix': {'addr': '10.0.0.0', 'len': 8}}))
    expr.append(match({'payload': {'protocol': 'ip', 'field': 'saddr'}}, '@' + name))
    if chain == 'forward' and exclusion is not None:
        expr.append(match({'meta': {'key': 'oifname'}}, exclusion, op='!='))
    expr.append({'accept': None})
    return {'rule': {'family': 'inet', 'table': 'manyfw', 'chain': chain, 'expr': expr}}


def listing(**changes):
    sets = [owned_set(name) for name in PAIR]
    rules = [source_rule(chain, name, **changes)
             for chain in ('input', 'forward') for name in PAIR]
    return {'nftables': [{'metainfo': {'version': '1.0.9'}}, *sets, *rules]}


class OwnedLayoutTests(unittest.TestCase):
    def run_layout(self, document):
        with tempfile.TemporaryDirectory() as directory:
            snapshot = pathlib.Path(directory) / 'owned.json'
            snapshot.write_text(json.dumps(document), encoding='utf-8')
            return subprocess.run(
                [sys.executable, '-I', '-', str(snapshot)],
                input=heredoc('v2_src_assert_owned_layout'),
                capture_output=True, text=True, check=False)

    def assertAccepts(self, document):
        result = self.run_layout(document)
        self.assertEqual((result.returncode, result.stderr), (0, ''), result.stdout)

    def assertRefuses(self, document, message):
        result = self.run_layout(document)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('Traceback', result.stderr)
        self.assertIn(message, result.stderr)

    def test_object_valued_rights_are_not_set_references(self):
        # The listing that crashed run 48343305521: dict rights (an interface
        # set, a prefix) next to the string reference of the owned set.
        self.assertAccepts(listing())
        self.assertAccepts(listing(with_object_rights=False))
        # A bare string exclusion is the single-bridge form.
        self.assertAccepts(listing(exclusion='docker0'))

    def test_a_broken_layout_is_still_refused(self):
        document = listing()
        forward_b = next(e for e in document['nftables']
                         if e.get('rule', {}).get('chain') == 'forward'
                         and e['rule']['expr'][-3]['match']['right'] == '@' + PAIR[1])
        broken = dict(document, nftables=[e for e in document['nftables'] if e is not forward_b])
        self.assertRefuses(broken, 'the pair is not matched by one input and one forward rule per set')
        self.assertRefuses(listing(exclusion={'set': ['br-0123456789ab']}),
                           'the forward rule does not exclude the Docker bridges')
        self.assertRefuses(listing(exclusion={'prefix': {'addr': '10.0.0.0', 'len': 8}}),
                           'the forward rule does not exclude the Docker bridges')
        self.assertRefuses(listing(exclusion=None), 'the forward rule does not exclude the Docker bridges')
        sets = [owned_set(PAIR[0]), owned_set(PAIR[1], timeout=60)]
        self.assertRefuses(dict(document, nftables=[
            e for e in document['nftables'] if 'set' not in e] + sets), 'unexpected set')
        self.assertRefuses({'nftables': [owned_set(PAIR[0])]}, 'expected one owned set pair')

    def test_a_rule_matching_both_sets_of_the_pair_is_refused(self):
        document = listing()
        rule = next(e for e in document['nftables'] if e.get('rule', {}).get('chain') == 'input')
        rule['rule']['expr'].insert(
            0, match({'payload': {'protocol': 'ip', 'field': 'saddr'}}, '@' + PAIR[1]))
        self.assertRefuses(document, 'a rule matches more than one set of the pair')

    def test_the_other_listing_assertions_accept_object_rights_too(self):
        # Every other heredoc of the library that reads a listing's rules.
        for function in ('v2_src_assert_no_sets',):
            with tempfile.TemporaryDirectory() as directory:
                snapshot = pathlib.Path(directory) / 'owned.json'
                snapshot.write_text(json.dumps(listing(exclusion=None)), encoding='utf-8')
                result = subprocess.run(
                    [sys.executable, '-I', '-', str(snapshot)], input=heredoc(function),
                    capture_output=True, text=True, check=False)
                self.assertNotIn('Traceback', result.stderr)
                self.assertNotEqual(result.returncode, 0, 'sets are present in this listing')


class CollectionDurationTests(unittest.TestCase):
    """docker-sync logs how long its Docker collection took every step; the
    healthy window asserts no slow-collection WARNING and keeps the durations."""

    def summarize(self, journal):
        with tempfile.TemporaryDirectory() as directory:
            log = pathlib.Path(directory) / 'journal.log'
            log.write_text(journal, encoding='utf-8')
            target = pathlib.Path(directory) / 'durations.json'
            result = subprocess.run(
                [sys.executable, '-I', '-', str(log), str(target)],
                input=heredoc('v2_src_collection_durations'),
                capture_output=True, text=True, check=False)
            summary = json.loads(target.read_text()) if target.exists() else None
            return result, summary

    def test_the_durations_are_summarized_as_evidence(self):
        result, summary = self.summarize(
            'docker-sync: collected Docker in 120 ms\n'
            'synced docker_src_0123456789abcdef_v4_a: 172.30.65.77\n'
            'docker-sync: collected Docker in 80 ms\n'
            'docker-sync: collected Docker in 2400 ms\n'
            'docker-sync: collected Docker in 100 ms\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(summary, {'steps': 4, 'min_ms': 80, 'median_ms': 110.0, 'max_ms': 2400,
                                   'warning_threshold_ms': 3000, 'age_bound_ms': 5000})

    def test_a_journal_without_a_duration_is_refused(self):
        result, summary = self.summarize('synced docker_src_0123456789abcdef_v4_a: 172.30.65.77\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(summary)

    def test_the_healthy_window_refuses_a_slow_collection_warning(self):
        library = LIBRARY.read_text(encoding='utf-8')
        window = library[library.index('A healthy watcher keeps the allowed container admitted'):
                         library.index('v2_docker_source_healthy_watcher_continuous Passed')]
        self.assertIn("grep -qF 'docker-sync: WARNING: the Docker collection took'", window)
        self.assertIn('healthy-collection-durations.json', window)
        # The text the check looks for is the one docker-sync logs.
        source = (LIBRARY.parents[4] / 'crates' / 'manyfw-cli' / 'src' / 'nft_apply'
                  / 'docker_sync.rs').read_text(encoding='utf-8')
        self.assertIn('docker-sync: WARNING: the Docker collection took', source)
        self.assertIn('docker-sync: collected Docker in {} ms', source)


class NamespaceChainTests(unittest.TestCase):
    """The namespace-chain scenario's guest assertions, on synthetic data."""

    WEB = 'a' * 64
    SIDECAR = 'b' * 64

    def container(self, container_id, **fields):
        return dict({'instance': {'id': container_id}, 'names': ['x']}, **fields)

    def identity(self, web, sidecar, kernel='64 4026532001\n'):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / 'obs.json').write_text(json.dumps(
                {'docker': {'containers': [web, sidecar]}}), encoding='utf-8')
            (root / 'ns.txt').write_text(kernel, encoding='utf-8')
            result = subprocess.run(
                [sys.executable, '-I', '-', str(root / 'obs.json'), self.WEB, self.SIDECAR,
                 str(root / 'ns.txt'), str(root / 'out.json')],
                input=heredoc('v2_src_record_namespace_identity'),
                capture_output=True, text=True, check=False)
            out = root / 'out.json'
            return result, json.loads(out.read_text()) if out.exists() else None

    def test_one_inode_for_web_and_the_sidecar_is_recorded(self):
        namespace = {'dev': 64, 'ino': 4026532001}
        result, summary = self.identity(self.container(self.WEB, netns=namespace),
                                        self.container(self.SIDECAR, netns=namespace))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(summary['kernel'], {'dev': 64, 'ino': 4026532001})
        self.assertEqual(summary['web']['netns'], summary['sidecar']['netns'])

    def test_a_gap_a_missing_or_different_namespace_is_refused(self):
        namespace = {'dev': 64, 'ino': 4026532001}
        other = {'dev': 64, 'ino': 4026532099}
        for web, sidecar, kernel, message in (
            (self.container(self.WEB, netns_gap='no pid'), self.container(self.SIDECAR, netns=namespace),
             '64 4026532001', 'could not be identified'),
            (self.container(self.WEB), self.container(self.SIDECAR, netns=namespace),
             '64 4026532001', 'shows no netns'),
            (self.container(self.WEB, netns=namespace), self.container(self.SIDECAR, netns=other),
             '64 4026532001', 'differ'),
            (self.container(self.WEB, netns=namespace), self.container(self.SIDECAR, netns=namespace),
             '64 4026532777', "is not the kernel's"),
        ):
            with self.subTest(message=message):
                result, summary = self.identity(web, sidecar, kernel)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn('Traceback', result.stderr)
                self.assertIn(message, result.stderr)

    def forward_check(self, report, rc):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'report.json'
            path.write_text(json.dumps(report), encoding='utf-8')
            return subprocess.run(
                [sys.executable, '-I', '-', str(path), str(rc)],
                input=heredoc('v2_src_forward_check_not_in_sync'),
                capture_output=True, text=True, check=False)

    def test_forward_check_must_not_be_in_sync_while_an_address_is_withheld(self):
        for status in ('unknown', 'drifted'):
            self.assertEqual(self.forward_check({'status': status, 'details': []}, 1).returncode, 0)
        for status, rc in (('in_sync', 0), ('no_forward_rules', 0), ('unknown', 0), ('drifted', 2)):
            with self.subTest(status=status, rc=rc):
                self.assertNotEqual(self.forward_check({'status': status, 'details': []}, rc).returncode, 0)

    def test_the_scenario_is_registered_in_the_shard_that_runs_it(self):
        plan_path = LIBRARY.parent / 'production_recovery_shards.py'
        text = plan_path.read_text(encoding='utf-8')
        self.assertIn('"v2_docker_source_namespace_chain_withheld"', text)
        library = LIBRARY.read_text(encoding='utf-8')
        self.assertIn('mark v2_docker_source_namespace_chain_withheld Passed', library)


if __name__ == '__main__':
    unittest.main()
