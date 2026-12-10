"""Synthetic receipts only; never runs a guest or firewall command."""
import hashlib
import ast
import copy
import io
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess
import tempfile
import tarfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('acceptance', pathlib.Path(__file__).with_name('issue24-acceptance.py'))
acceptance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acceptance)
REAL_INVENTORY = acceptance.production_inventory
batch_spec = importlib.util.spec_from_file_location(
    'nft_batch_evidence', pathlib.Path(__file__).with_name('validate-production-nft-batches.py'))
nft_batch_evidence = importlib.util.module_from_spec(batch_spec)
batch_spec.loader.exec_module(nft_batch_evidence)


class NftBatchEvidenceTests(unittest.TestCase):
    def test_accepts_json_manyfw_table_transactions(self):
        batch = json.dumps({'nftables': [
            {'create': {'table': {'family': 'inet', 'name': 'manyfw'}}},
            {'add': {'rule': {
                'family': 'inet', 'table': 'manyfw', 'chain': 'forward',
                'expr': [{'drop': None}],
            }}},
            {'delete': {'table': {'family': 'inet', 'name': 'manyfw'}}},
        ]})
        nft_batch_evidence.validate(batch)

    def test_accepts_leading_handle_delete_of_verified_manyfw_table(self):
        for batch in (
            [{'delete': {'table': {'family': 'inet', 'handle': 7}}}],
            [
                {'delete': {'table': {'family': 'inet', 'handle': 7}}},
                {'create': {'table': {'family': 'inet', 'name': 'manyfw'}}},
            ],
        ):
            with self.subTest(batch=batch):
                nft_batch_evidence.validate(json.dumps({'nftables': batch}))

    def test_rejects_malformed_or_misplaced_handle_delete(self):
        for batch, message in (
            ([{'delete': {'table': {'family': 'inet', 'handle': 0}}}],
             'invalid nftables operation'),
            ([{'delete': {'table': {'family': 'inet', 'handle': True}}}],
             'invalid nftables operation'),
            ([{'delete': {'table': {'family': 'inet', 'handle': '7'}}}],
             'invalid nftables operation'),
            ([{'delete': {'table': {'family': 'ip', 'handle': 7}}}],
             'invalid nftables operation'),
            ([{'delete': {'table': {'family': 'inet', 'handle': 7, 'comment': 'x'}}}],
             'invalid nftables operation'),
            ([
                {'create': {'table': {'family': 'inet', 'name': 'manyfw'}}},
                {'delete': {'table': {'family': 'inet', 'handle': 7}}},
            ], 'misplaced handle delete'),
        ):
            with self.subTest(batch=batch), self.assertRaisesRegex(ValueError, message):
                nft_batch_evidence.validate(json.dumps({'nftables': batch}))

    def test_rejects_flush_operation_in_json(self):
        batch = json.dumps({'nftables': [
            {'flush': {'table': {'family': 'inet', 'name': 'manyfw'}}},
        ]})
        with self.assertRaisesRegex(ValueError, 'flush operation'):
            nft_batch_evidence.validate(batch)

    def test_rejects_missing_manyfw_transaction(self):
        batch = json.dumps({'nftables': [
            {'add': {'table': {'family': 'inet', 'name': 'docker'}}},
        ]})
        with self.assertRaisesRegex(ValueError, 'mutates outside inet manyfw'):
            nft_batch_evidence.validate(batch)

    def test_rejects_nested_metadata_decoy_as_table_evidence(self):
        batch = json.dumps({'nftables': [
            {'add': {'metadata': {'family': 'inet', 'name': 'manyfw'}}},
        ]})
        with self.assertRaisesRegex(ValueError, 'invalid nftables operation'):
            nft_batch_evidence.validate(batch)

    def test_rejects_unexpected_json_envelope(self):
        batch = json.dumps({
            'metadata': {'nftables': [
                {'create': {'table': {'family': 'inet', 'name': 'manyfw'}}},
            ]},
        })
        with self.assertRaisesRegex(ValueError, 'invalid nftables batch envelope'):
            nft_batch_evidence.validate(batch)

    def test_rejects_foreign_mutation_in_batch_with_manyfw_operation(self):
        batch = json.dumps({'nftables': [
            {'create': {'table': {'family': 'inet', 'name': 'manyfw'}}},
            {'add': {'rule': {
                'family': 'inet', 'table': 'docker-bridges', 'chain': 'forward',
                'expr': [{'drop': None}],
            }}},
        ]})
        with self.assertRaisesRegex(ValueError, 'invalid nftables operation'):
            nft_batch_evidence.validate(batch)

    def test_rejects_foreign_table_mutation_in_batch_with_manyfw(self):
        batch = json.dumps({'nftables': [
            {'create': {'table': {'family': 'inet', 'name': 'manyfw'}}},
            {'delete': {'table': {'family': 'inet', 'name': 'docker-bridges'}}},
        ]})
        with self.assertRaisesRegex(ValueError, 'mutates outside inet manyfw'):
            nft_batch_evidence.validate(batch)

    def test_accepts_the_owned_output_chain_and_refuses_other_hooks(self):
        # #65 stage 3 adds ManyFW's output filter chain at -180 (run 47853079293
        # refused its batch). Other hooks and chain types stay refused.
        def batch(**chain):
            details = {'family': 'inet', 'table': 'manyfw', 'name': chain.pop('name', 'output'),
                       'type': 'filter', 'hook': 'output', 'prio': -180, 'policy': 'accept'}
            details.update(chain)
            return json.dumps({'nftables': [
                {'create': {'table': {'family': 'inet', 'name': 'manyfw'}}},
                {'add': {'chain': details}},
            ]})
        nft_batch_evidence.validate(batch())
        # An object or list where a hook or priority belongs is a malformed
        # batch to refuse, never an unhashable-value crash.
        for bad in ({'hook': 'prerouting'}, {'hook': 'postrouting'}, {'type': 'nat'},
                    {'policy': 'drop'}, {'prio': 'x'}, {'hook': {'set': ['output']}},
                    {'hook': ['output']}, {'prio': {'x': 1}}, {'prio': [-180]}):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, 'invalid nftables operation'):
                    nft_batch_evidence.validate(batch(**bad))

    def test_accepts_the_owned_nat_chains_only_at_their_hooks_and_priorities(self):
        # #65 stage 4 adds ManyFW's dstnat (prerouting -110) and srcnat
        # (postrouting 90) nat chains; any other nat chain stays refused.
        def batch(**chain):
            details = {'family': 'inet', 'table': 'manyfw', 'name': 'dstnat',
                       'type': 'nat', 'hook': 'prerouting', 'prio': -110, 'policy': 'accept'}
            details.update(chain)
            return json.dumps({'nftables': [
                {'create': {'table': {'family': 'inet', 'name': 'manyfw'}}},
                {'add': {'chain': details}},
            ]})
        nft_batch_evidence.validate(batch())
        nft_batch_evidence.validate(batch(name='srcnat', hook='postrouting', prio=90))
        for bad in ({'prio': -100}, {'hook': 'postrouting'}, {'hook': 'output', 'prio': -110},
                    {'hook': 'input'}, {'policy': 'drop'}, {'type': 'route'},
                    {'name': 'srcnat', 'hook': 'postrouting', 'prio': 100},
                    {'type': 'filter'}, {'hook': {'set': ['prerouting']}}, {'prio': [-110]},
                    {'type': 'nat', 'hook': ['prerouting'], 'prio': {'a': 1}}):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, 'invalid nftables operation'):
                    nft_batch_evidence.validate(batch(**bad))

    def test_accepts_only_the_owned_docker_source_set_pairs_and_timed_element_creates(self):
        # #65 stage 5 (chains-v11): Apply and restore declare the owned
        # docker: source set PAIRS (`_a`, `_b`) with `flags timeout` and the
        # fixed element timeout; docker-sync only CREATES elements (an add
        # with NLM_F_EXCL, so an existing element is never updated), each with
        # a timeout of 1 to 30, never `add`s an element and never deletes one. Flushes stay refused, and so
        # does any other set, flag, timeout, name, or element shape.
        name = 'docker_src_0123456789abcdef_v4_a'
        def batch(*commands):
            return json.dumps({'nftables': list(commands)})
        def declared(**fields):
            details = {'family': 'inet', 'table': 'manyfw', 'name': name,
                       'type': 'ipv4_addr', 'flags': ['timeout'], 'timeout': 30}
            details.update(fields)
            return {'add': {'set': details}}
        def timed(address='172.30.65.10', **fields):
            elem = {'val': address, 'timeout': 30}
            elem.update(fields)
            return {'elem': elem}
        def element(verb='create', **fields):
            details = {'family': 'inet', 'table': 'manyfw', 'name': name,
                       'elem': [timed() if verb in ('create', 'add') else '172.30.65.10']}
            details.update(fields)
            return {verb: {'element': details}}
        nft_batch_evidence.validate(batch(
            {'create': {'table': {'family': 'inet', 'name': 'manyfw'}}}, declared()))
        # Both sets of a pair are declared, in both families.
        nft_batch_evidence.validate(batch(
            declared(), declared(name='docker_src_0123456789abcdef_v4_b'),
            declared(name='docker_src_0123456789abcdef_v6_a', type='ipv6_addr'),
            declared(name='docker_src_0123456789abcdef_v6_b', type='ipv6_addr')))
        nft_batch_evidence.validate(batch(element()))
        # A renewal: the address created in the other set of its pair.
        nft_batch_evidence.validate(batch(
            element(), element(name='docker_src_0123456789abcdef_v4_b')))
        # A lease anchored to an observation that began some seconds ago.
        for timeout in (1, 20, 22, 29, 30):
            nft_batch_evidence.validate(batch(element(elem=[timed(timeout=timeout)])))
        nft_batch_evidence.validate(batch(
            declared(name='docker_src_0123456789abcdef_v6_b', type='ipv6_addr'),
            element(name='docker_src_0123456789abcdef_v6_b', elem=[timed('fd65::10')])))
        for bad in (
            declared(type='ipv6_addr'),
            declared(flags=['interval']),
            declared(flags=['timeout', 'interval']),
            declared(timeout=3600),
            declared(timeout='30'),
            declared(size=65535),
            {'add': {'set': {'family': 'inet', 'table': 'manyfw', 'name': name,
                             'type': 'ipv4_addr'}}},
            {'add': {'set': {'family': 'inet', 'table': 'manyfw', 'name': name,
                             'type': 'ipv4_addr', 'flags': ['timeout']}}},
            declared(name='allowed'),
            declared(table='filter'),
            # A v10 set (no slot), a third slot, and a bare base are not owned sets.
            declared(name='docker_src_0123456789abcdef_v4'),
            declared(name='docker_src_0123456789abcdef_v4_c'),
            declared(name='docker_src_0123456789abcdef_v4_ab'),
            declared(name='docker_src_0123456789abcdef_v4_a_b'),
            declared(name='docker_src_0123456789abcdef_v4_', ),
            element(name='docker_src_0123456789abcdef_v4'),
            element(name='docker_src_0123456789abcdef_v4_c'),
            element(elem=[timed('fd65::10')]),
            element(elem=[{'prefix': {'addr': '172.30.65.0', 'len': 24}}]),
            element(elem=[]),
            # An add names its timeout, 1 to the fixed 30.
            element(elem=['172.30.65.10']),
            element(elem=[{'elem': {'val': '172.30.65.10'}}]),
            element(elem=[timed(timeout=3600)]),
            element(elem=[timed(timeout=31)]),
            element(elem=[timed(timeout=0)]),
            element(elem=[timed(timeout=-1)]),
            element(elem=[timed(timeout='30')]),
            element(elem=[timed(expires=5)]),
            element(elem=[timed(comment='x')]),
            # A plain `add` of an element updates the expiry of one that exists
            # (Linux 6.12 and later): never valid, alone or beside a create.
            element('add'),
            element('add', name='docker_src_0123456789abcdef_v4_b'),
            element('insert'),
            # Nothing is ever deleted: not a plain address, not a timed one, not the set.
            element('delete'),
            element('delete', elem=[timed()]),
            element('delete', elem=['172.30.65.10', '172.30.65.77']),
            element('delete', name='docker_src_0123456789abcdef_v4_b'),
            element(name='docker_src_0123456789ABCDEF_v4_a'),
            element(timeout=5),
            element(table='filter'),
            element('replace'),
            {'delete': {'set': {'family': 'inet', 'table': 'manyfw', 'name': name}}},
        ):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, 'invalid nftables operation'):
                    nft_batch_evidence.validate(batch(bad))
        # A delete or an add beside a valid create refuses the whole batch.
        for other in (element('delete'), element('add')):
            with self.assertRaisesRegex(ValueError, 'invalid nftables operation'):
                nft_batch_evidence.validate(batch(element(), other))
        with self.assertRaisesRegex(ValueError, 'flush'):
            nft_batch_evidence.validate(batch(
                {'flush': {'set': {'family': 'inet', 'table': 'manyfw', 'name': name}}}))

    def test_rejects_rule_without_expression(self):
        batch = json.dumps({'nftables': [
            {'add': {'rule': {
                'family': 'inet', 'table': 'manyfw', 'chain': 'input',
            }}},
        ]})
        with self.assertRaisesRegex(ValueError, 'invalid nftables operation'):
            nft_batch_evidence.validate(batch)

    def test_rejects_chain_without_required_name(self):
        batch = json.dumps({'nftables': [
            {'add': {'chain': {'family': 'inet', 'table': 'manyfw'}}},
        ]})
        with self.assertRaisesRegex(ValueError, 'invalid nftables operation'):
            nft_batch_evidence.validate(batch)

    def test_rejects_boolean_base_chain_priority(self):
        batch = json.dumps({'nftables': [
            {'add': {'chain': {
                'family': 'inet', 'table': 'manyfw', 'name': 'input',
                'type': 'filter', 'hook': 'input', 'policy': 'accept',
                'prio': True,
            }}},
        ]})
        with self.assertRaisesRegex(ValueError, 'invalid nftables operation'):
            nft_batch_evidence.validate(batch)

    def test_rejects_malformed_or_empty_archive(self):
        for batch in ('not-json\n', '\n'):
            with self.subTest(batch=batch), self.assertRaises(ValueError):
                nft_batch_evidence.validate(batch)


class AcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.recovery = pathlib.Path(self.temp.name) / 'recovery'
        self.packet = pathlib.Path(self.temp.name) / 'packet'
        self.inventory = {'Cargo.toml', 'Cargo.lock', 'crates/demo/src/main.rs',
                          'crates/demo/build.rs', 'crates/demo/policy.template'}
        patcher = mock.patch.object(acceptance, 'production_inventory', return_value=self.inventory)
        patcher.start()
        self.addCleanup(patcher.stop)
        for root in (self.recovery, self.packet):
            root.mkdir()
            (root / 'vm-down.log').write_text('Stopped and removed disposable guest state.\n')
            contract = (acceptance.RECOVERY_CONTRACT if root == self.recovery
                        else acceptance.PACKET_CONTRACT)
            self.write(root, 'source-manifest.json', {'contract_version': contract,
                       'sources': [{'path': p, 'sha256': 'a' * 64}
                                   for p in sorted(self.inventory)]})
            (root / 'installed-binary.sha256').write_text('b' * 64 + '  /usr/bin/manyfw\n')
        statuses = {name: 'Passed' for name in acceptance.RECOVERY}
        (self.recovery / 'status.tsv').write_text(''.join(f'{n}\t{s}\n' for n, s in statuses.items()))
        # An unsharded run owns the observed-apply mark: its guest archived both
        # kinds of check-only batch.
        (self.recovery / 'production-nft-batches.txt').write_text(
            'CHECK-PROBE {"nftables":[]}\nCHECK-OWNED {"nftables":[]}\n{"nftables":[]}\n')
        self.rg = {'contract_version': acceptance.RECOVERY_CONTRACT, 'suite_type': 'production_recovery',
                   'teardown': 'destroyed', 'critical_scenarios': dict(statuses, harness_completion='Passed'),
                   'recovery_eligible': True, 'release_eligible': False, 'compatibility_scenarios': {
                       'tailscale_interoperability': {
                           'status': 'NotApplicable',
                           'deferred_contract': 'docs/specs/issue-24-linux-enforcement.md'}}}
        self.write(self.recovery, 'issue24-release-gate.json', self.rg)
        (self.recovery / 'metadata.txt').write_text('candidate_commit=' + 'c' * 40 + '\nbinary_sha256=' + 'b' * 64 + '\n')
        (self.packet / 'commit.txt').write_text('c' * 40 + '\n')
        (self.packet / 'installed-binary.sha256').write_text('b' * 64 + '  /usr/bin/manyfw\n' + 'd' * 64 + '  /tmp/issue24-linux-packet-guest.py\n')
        (self.packet / 'artifacts.sha256').write_text('b' * 64 + '  /build/manyfw\n' + 'd' * 64 + '  /repo/issue24-linux-packet-guest.py\n')
        self.results = {'contract_version': acceptance.PACKET_CONTRACT, 'complete': True,
                        'expected_cases': sorted(acceptance.packet_cases()),
                        'passed_cases': sorted(acceptance.packet_cases()), 'missing_coverage': [],
                        'limitations': {
                            'packet_offload': 'unsupported and not disabled or exhaustively observed by this suite',
                            'unobservable_or_bypass_paths': 'unknown/unsupported; no control claim',
                            'other_hooks': 'OUTPUT and FORWARD unsupported',
                         },
                         'cases': {}}
        self.ruleset_files = {}
        for name in acceptance.packet_cases():
            ipv6 = 'ipv6' in name or name.startswith('Icmpv6')
            self.results['cases'][name] = {'outcome': acceptance.expected_outcome(name),
                'wire_events': [{'kind': 'icmpv6-unreachable' if ipv6 else 'icmp-unreachable',
                                 'icmp_type': 1 if ipv6 else 3, 'icmp_code': 4 if ipv6 else 3}]}
            self.results['cases'][name + '-nft'] = json.dumps({'nftables': [{'rule': {'comment': 'test only'}}]})
        for name, payload in (
            ('outbound-return-default-deny', 'outbound-return'),
            ('loopback-default-deny', 'lo'),
        ):
            self.results['cases'][name] = {
                'outcome': 'allow',
                'exchange': {'sent': payload, 'received': payload},
            }
            self.add_ruleset_evidence(
                name, ['manyfw-exception-v1-established-related',
                       'manyfw-exception-v1-loopback',
                       'manyfw-exception-v1-icmpv6-control',
                       'manyfw-exception-v1-dhcpv6-client',
                       'manyfw-default-v1-v4'],
            )
        name = 'icmpv6-neighbor-discovery-default-deny'
        self.results['cases'][name] = {
            'outcome': 'allow',
            'echo_outcome': 'drop',
            'wire_events': [
                {'kind': 'icmpv6-neighbor-solicit', 'source': 'fd24:0::2',
                 'destination': 'ff02::1:ff00:1', 'target': 'fd24:0::1'},
                {'kind': 'icmpv6-neighbor-advert', 'source': 'fd24:0::1',
                 'destination': 'fd24:0::2', 'target': 'fd24:0::1'},
            ],
            'neighbor': {'lladdr': '02:00:00:00:00:02', 'state': ['REACHABLE']},
        }
        self.add_ruleset_evidence(
            name, ['manyfw-exception-v1-established-related',
                   'manyfw-exception-v1-loopback',
                   'manyfw-exception-v1-icmpv6-control',
                   'manyfw-exception-v1-dhcpv6-client', 'manyfw-default-v1-v6'],
        )
        # Schema v2 routed FORWARD allow (#65 stage 2): one probe per path.
        self.results['cases'][acceptance.ROUTED_V2_CASE] = {
            label: {'outcome': outcome, 'wire_events': []}
            for label, outcome in acceptance.ROUTED_V2_OUTCOMES.items()}
        self.results['cases']['default-Reject'] = {
            'stage': 'apply', 'returncode': 2, 'error': 'default Reject is unsupported',
            'before': {'nftables': []}, 'after': {'nftables': []}}
        legacy_diagnostic = (
            'backend: allow rule issue24-packet conflicts with foreign rule table '
            'iptables-legacy/filter chain INPUT hook Input priority unknown handle unknown '
            'owner unknown; resolve the foreign rule in its owning tool'
        )
        self.results['cases']['iptables-legacy-active-refusal'] = {
            'stage': 'apply',
            'returncode': 1,
            'error': json.dumps({'diagnostic': legacy_diagnostic}),
            'before': {'nftables': []},
            'after': {'nftables': []},
            'legacy_tables': 'filter\n',
            'legacy_dump': '*filter\n[0:0] -A INPUT -p tcp -m tcp --dport 65434 -j DROP\nCOMMIT\n',
            'legacy_dump_after': '*filter\n[0:0] -A INPUT -p tcp -m tcp --dport 65434 -j DROP\nCOMMIT\n',
        }
        foreign_state = {'nftables': [
            {'table': {'family': 'inet', 'name': 'm24foreign'}},
            {'chain': {'family': 'inet', 'table': 'm24foreign', 'name': 'input'}},
            {'rule': {'family': 'inet', 'table': 'm24foreign', 'chain': 'input',
                      'handle': 7, 'expr': [{'drop': None}]}},
        ]}
        for name in acceptance.packet_cases():
            if not name.startswith('composition-') or not name.endswith('-drop'):
                continue
            try:
                priority = name.split('-')[-2]
            except IndexError:
                priority = 'unknown'
            diagnostic = (
                'allow rule issue24-packet conflicts with foreign rule table m24foreign '
                'chain input hook Input priority ' + priority +
                ' handle 7 owner unknown; resolve the foreign rule in its owning tool'
            )
            self.results['cases'][name] = {
                'stage': 'apply',
                'returncode': 1,
                'error': json.dumps({'diagnostic': 'backend: ' + diagnostic}),
                'before': foreign_state,
                'after': foreign_state,
                'plan_applicability': 'Applicable',
                'observed_plan_applicability': {'Blocked': {'reasons': []}},
                'observed_plan_diagnostic': diagnostic,
                'observed_plan_fingerprint': 'fnv1a64:0123456789abcdef',
                'outcome': 'drop',
                'packet_before': 'drop',
                'packet_after': 'drop',
            }
        for family in ('v4', 'v6'):
            name = f'iptables-nft-{family}-DROP'
            diagnostic = (
                'backend: allow rule issue24-packet conflicts with foreign rule table '
                'filter chain INPUT hook Input priority 0 handle 3 owner unknown; '
                'resolve the foreign rule in its owning tool before applying'
            )
            self.results['cases'][name + '-refusal'] = {
                'stage': 'apply',
                'returncode': 1,
                'error': json.dumps({'diagnostic': diagnostic}),
                'before': foreign_state,
                'after': foreign_state,
                'iptables_before': '-A INPUT -j DROP\n',
                'iptables_after': '-A INPUT -j DROP\n',
            }
            self.results['cases'][name + '-iptables-checkpoint'] = '-A INPUT -j DROP\n'
        (self.packet / 'run.log').write_text('synthetic test run only\n')
        self.sync_packet()

    @staticmethod
    def write(root, name, value):
        (root / name).write_text(json.dumps(value))

    def sync_packet(self):
        self.write(self.packet, 'evidence.json', self.results)
        self.write(self.packet, 'gate.json', {'contract_version': acceptance.PACKET_CONTRACT,
                   'suite': 'linux-input-packets', 'teardown': 'destroyed',
                   'packet_eligible': True, 'release_eligible': False, 'results': self.results})
        self.archive(self.ruleset_files)
        self.checksums()

    def add_ruleset_evidence(self, name, comments):
        def expression(comment, applied):
            if comment == 'manyfw-exception-v1-established-related':
                return [{'match': {'op': '==' if applied else 'in',
                                   'left': {'ct': {'key': 'state'}},
                                   'right': {'set': ['established', 'related']}}},
                        {'accept': None}]
            if comment == 'manyfw-exception-v1-loopback':
                return [{'match': {'op': '==', 'left': {'meta': {'key': 'iifname'}},
                                   'right': 'lo'}}, {'accept': None}]
            if comment == 'manyfw-exception-v1-icmpv6-control':
                names = ['nd-neighbor-solicit', 'nd-neighbor-advert',
                         'nd-router-solicit', 'nd-router-advert']
                if applied:
                    return [{'match': {'op': '==',
                                       'left': {'payload': {'protocol': 'icmpv6', 'field': 'type'}},
                                       'right': {'set': list(reversed(names))}}},
                            {'accept': None}]
                return [
                    {'match': {'op': '==', 'left': {'meta': {'key': 'l4proto'}},
                               'right': 'ipv6-icmp'}},
                    {'match': {'op': 'in',
                               'left': {'payload': {'protocol': 'icmpv6', 'field': 'type'}},
                               'right': {'set': names}}},
                    {'accept': None},
                ]
            if comment == 'manyfw-exception-v1-dhcpv6-client':
                return [
                    {'match': {'op': '==',
                               'left': {'payload': {'protocol': 'ip6', 'field': 'saddr'}},
                               'right': {'prefix': {'addr': 'fe80::', 'len': 10}}}},
                    {'match': {'op': '==',
                               'left': {'payload': {'protocol': 'udp', 'field': 'sport'}},
                               'right': 547}},
                    {'match': {'op': '==',
                               'left': {'payload': {'protocol': 'udp', 'field': 'dport'}},
                               'right': 546}},
                    {'accept': None},
                ]
            return [{'match': {'op': '==', 'left': {'meta': {'key': 'nfproto'}},
                               'right': 'ipv4'}}, {'drop': None}]

        references = {}
        for stage in ('applied', 'restored'):
            path = f'{name}.{stage}.nft.json'
            references[stage] = path
            rules = ([{'rule': {'comment': comment, 'expr': expression(comment, True)}}
                      for comment in comments]
                     if stage == 'applied' else [])
            self.ruleset_files[path] = json.dumps({'nftables': rules}).encode()
        self.results['cases'][name + '-rulesets'] = references
        submitted_path = f'{name}.submitted.nft.json'
        commands = [
            {'add': {'rule': {'comment': comment, 'expr': expression(comment, False)}}}
            for comment in comments
        ]
        self.ruleset_files[submitted_path] = json.dumps({'nftables': commands}).encode()
        self.results['cases'][name + '-submitted-json'] = submitted_path

    def archive(self, extra=None):
        with tarfile.open(self.packet / 'guest-artifacts.tar.gz', 'w:gz') as archive:
            data = json.dumps(self.results).encode()
            member = tarfile.TarInfo('./evidence.json')
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
            for name, data in (extra or {}).items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))

    def checksums(self):
        (self.packet / 'SHA256SUMS').write_text(''.join(
            hashlib.sha256(p.read_bytes()).hexdigest() + '  ' + p.name + '\n'
            for p in sorted(self.packet.iterdir()) if p.name != 'SHA256SUMS'))

    def result(self):
        return acceptance.aggregate(self.recovery, self.packet)

    def test_iptables_composition_cases_both_require_drop(self):
        for family in ('v4', 'v6'):
            for external in ('ACCEPT', 'DROP'):
                self.assertEqual(
                    acceptance.expected_outcome(f'iptables-nft-{family}-{external}'), 'drop')

    def test_routed_v2_forward_case_requires_each_probe_outcome(self):
        self.assertIn(acceptance.ROUTED_V2_CASE, acceptance.packet_cases())
        self.assertTrue(self.result()['evidence_gates_passed'])
        for label, wrong in (('allowed', 'drop'), ('other-source', 'allow'),
                             ('input-still-open', 'drop')):
            with self.subTest(label=label):
                saved = copy.deepcopy(self.results['cases'][acceptance.ROUTED_V2_CASE])
                self.results['cases'][acceptance.ROUTED_V2_CASE][label]['outcome'] = wrong
                self.sync_packet()
                result = self.result()
                self.assertFalse(result['evidence_gates_passed'])
                self.assertIn('routed destination-CIDR forward allow evidence mismatch',
                              result['blockers'])
                self.results['cases'][acceptance.ROUTED_V2_CASE] = saved
                self.sync_packet()

    def test_cross_family_and_protocol_composition_cases_are_required(self):
        cases = {f'composition-{family}-{protocol}-{priority}-{verdict}'
                 for family, protocol in (('v6', 'Tcp'), ('v4', 'Udp'))
                 for priority in (-400, 100) for verdict in ('accept', 'drop')}
        self.assertTrue(cases <= acceptance.packet_cases())
        self.assertEqual(len(cases), 8)
        self.assertEqual(len(acceptance.packet_cases()), 109)
        self.assertTrue(all(acceptance.expected_outcome(case) == 'drop' for case in cases))

    def test_success_receipt_never_authorizes_production(self):
        result = self.result()
        self.assertTrue(result['evidence_gates_passed'], result)
        self.assertFalse(result['generic_linux_accepted'])
        self.assertFalse(result['production_authorized'])
        self.assertEqual(result['source_runtime_review'], 'pending')
        self.assertEqual(result['compatibility_scenarios'], self.rg['compatibility_scenarios'])
        for item in result['evidence']:
            self.assertEqual(item['sha256'], hashlib.sha256(pathlib.Path(item['path']).read_bytes()).hexdigest())

    def test_default_reject_requires_pre_mutation_refusal_or_wire_proof(self):
        result = self.result()
        self.assertTrue(result['evidence_gates_passed'], result)
        self.assertFalse(result['generic_linux_accepted'])
        self.results['cases']['default-Reject']['after'] = {'nftables': [{'table': 'mutated'}]}
        self.sync_packet()
        result = self.result()
        self.assertFalse(result['generic_linux_accepted'])
        self.assertTrue(any('pre-mutation refusal' in blocker for blocker in result['blockers']))

    def test_active_legacy_evidence_requires_refusal_without_mutation(self):
        self.assertTrue(self.result()['evidence_gates_passed'])
        self.results['cases']['iptables-legacy-active-refusal']['legacy_dump_after'] = (
            '*filter\n[1:60] -A INPUT -p tcp -m tcp --dport 65434 -j DROP\nCOMMIT\n'
        )
        self.sync_packet()
        result = self.result()
        self.assertFalse(result['evidence_gates_passed'])
        self.assertTrue(any('active iptables-legacy conflict was not refused'
                            in blocker for blocker in result['blockers']))

    def test_active_legacy_evidence_requires_rule_not_comment_text(self):
        value = self.results['cases']['iptables-legacy-active-refusal']
        value['legacy_dump'] = '*filter\n# expected -A INPUT -p tcp -m tcp --dport 65434 -j DROP\nCOMMIT\n'
        value['legacy_dump_after'] = value['legacy_dump']
        self.sync_packet()
        result = self.result()
        self.assertFalse(result['evidence_gates_passed'])
        self.assertTrue(any('active iptables-legacy conflict was not refused'
                            in blocker for blocker in result['blockers']))

    def test_active_legacy_evidence_requires_valid_counters(self):
        value = self.results['cases']['iptables-legacy-active-refusal']
        value['legacy_dump'] = (
            '*filter\n[not-counters] -A INPUT -p tcp -m tcp --dport 65434 -j DROP\nCOMMIT\n'
        )
        value['legacy_dump_after'] = value['legacy_dump']
        self.sync_packet()
        result = self.result()
        self.assertFalse(result['evidence_gates_passed'])
        self.assertTrue(any('active iptables-legacy conflict was not refused'
                            in blocker for blocker in result['blockers']))

    def test_active_legacy_evidence_requires_filter_table_rule(self):
        value = self.results['cases']['iptables-legacy-active-refusal']
        value['legacy_dump'] = (
            '*nat\n[0:0] -A INPUT -p tcp -m tcp --dport 65434 -j DROP\n'
            'COMMIT\n*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n'
        )
        value['legacy_dump_after'] = value['legacy_dump']
        self.sync_packet()
        result = self.result()
        self.assertFalse(result['evidence_gates_passed'])
        self.assertTrue(any('active iptables-legacy conflict was not refused'
                            in blocker for blocker in result['blockers']))

    def test_exception_expressions_are_verified_in_submitted_and_applied_rulesets(self):
        name = 'outbound-return-default-deny'
        submitted_path = self.results['cases'][name + '-submitted-json']
        original_submitted = self.ruleset_files[submitted_path]
        submitted = json.loads(self.ruleset_files[submitted_path])
        icmp_rule = next(command['add']['rule'] for command in submitted['nftables']
                         if command.get('add', {}).get('rule', {}).get('comment') ==
                         'manyfw-exception-v1-icmpv6-control')
        icmp_rule['expr'][1]['match']['right']['set'].pop()
        self.ruleset_files[submitted_path] = json.dumps(submitted).encode()
        self.sync_packet()
        result = self.result()
        self.assertFalse(result['evidence_gates_passed'])
        self.assertTrue(any('invalid default-deny exception expression' in blocker
                            for blocker in result['blockers']))

        self.ruleset_files[submitted_path] = original_submitted
        applied_path = self.results['cases'][name + '-rulesets']['applied']
        applied = json.loads(self.ruleset_files[applied_path])
        icmp_rule = next(item['rule'] for item in applied['nftables']
                         if item.get('rule', {}).get('comment') ==
                         'manyfw-exception-v1-icmpv6-control')
        icmp_rule['expr'][0]['match']['right']['set'].pop()
        self.ruleset_files[applied_path] = json.dumps(applied).encode()
        self.sync_packet()
        result = self.result()
        self.assertFalse(result['evidence_gates_passed'])
        self.assertTrue(any('invalid default-deny exception expression' in blocker
                            for blocker in result['blockers']))

    def test_the_dhcpv6_exception_is_verified_exactly_and_required(self):
        name = 'outbound-return-default-deny'
        submitted_path = self.results['cases'][name + '-submitted-json']
        original = self.ruleset_files[submitted_path]

        def rule_of(document):
            return next(command['add']['rule'] for command in document['nftables']
                        if command.get('add', {}).get('rule', {}).get('comment') ==
                        'manyfw-exception-v1-dhcpv6-client')

        for label, edit in (
            ('a wider prefix', lambda rule: rule['expr'][0]['match'].update(
                right={'prefix': {'addr': 'fe00::', 'len': 7}})),
            ('another source port', lambda rule: rule['expr'][1]['match'].update(right=53)),
            ('another destination port', lambda rule: rule['expr'][2]['match'].update(right=22)),
            ('another verdict', lambda rule: rule['expr'].__setitem__(3, {'drop': None})),
        ):
            with self.subTest(label):
                submitted = json.loads(original)
                edit(rule_of(submitted))
                self.ruleset_files[submitted_path] = json.dumps(submitted).encode()
                self.sync_packet()
                result = self.result()
                self.assertFalse(result['evidence_gates_passed'])
                self.assertTrue(any('invalid default-deny exception expression' in blocker
                                    for blocker in result['blockers']), result['blockers'])
        with self.subTest('missing'):
            submitted = json.loads(original)
            submitted['nftables'] = [
                command for command in submitted['nftables']
                if command.get('add', {}).get('rule', {}).get('comment') !=
                'manyfw-exception-v1-dhcpv6-client']
            self.ruleset_files[submitted_path] = json.dumps(submitted).encode()
            self.sync_packet()
            result = self.result()
            self.assertFalse(result['evidence_gates_passed'])
            self.assertTrue(any('missing or duplicate default-deny exception rules' in blocker
                                for blocker in result['blockers']), result['blockers'])
        self.ruleset_files[submitted_path] = original

    def test_exception_expression_rejects_unexpected_object_fields(self):
        name = 'outbound-return-default-deny'
        submitted_path = self.results['cases'][name + '-submitted-json']
        submitted = json.loads(self.ruleset_files[submitted_path])
        loopback = next(command['add']['rule'] for command in submitted['nftables']
                        if command.get('add', {}).get('rule', {}).get('comment') ==
                        'manyfw-exception-v1-loopback')
        loopback['expr'][0]['log'] = {'prefix': 'unexpected'}
        self.ruleset_files[submitted_path] = json.dumps(submitted).encode()
        self.sync_packet()
        result = self.result()
        self.assertFalse(result['evidence_gates_passed'])
        self.assertTrue(any('invalid default-deny exception expression' in blocker
                            for blocker in result['blockers']))

        applied_path = self.results['cases'][name + '-rulesets']['applied']
        applied = json.loads(self.ruleset_files[applied_path])
        established = next(item['rule'] for item in applied['nftables']
                          if item.get('rule', {}).get('comment') ==
                          'manyfw-exception-v1-established-related')
        established['expr'][0]['match']['unexpected'] = True
        self.ruleset_files[applied_path] = json.dumps(applied).encode()
        self.sync_packet()
        result = self.result()
        self.assertFalse(result['evidence_gates_passed'])
        self.assertTrue(any('invalid default-deny exception expression' in blocker
                            for blocker in result['blockers']))

    def test_neighbor_proof_requires_the_target_specific_solicited_node_address(self):
        nd_events = self.results['cases'][
            'icmpv6-neighbor-discovery-default-deny']['wire_events']
        nd_events[0]['destination'] = 'ff02::1:ff00:2'
        self.sync_packet()
        result = self.result()
        self.assertFalse(result['evidence_gates_passed'])
        self.assertFalse(acceptance.ipv6_equal('ff02::1:ff00:2', 'ff02::1:ff00:1'))
        self.assertTrue(acceptance.ipv6_equal('fd24::2', 'fd24:0::2'))

    def test_every_bad_recovery_status_blocks_even_with_eligible_true(self):
        for name in acceptance.RECOVERY:
            for status in ('Failed', 'NotRun', 'NotApplicable'):
                with self.subTest(name=name, status=status):
                    self.rg['critical_scenarios'][name] = status
                    self.write(self.recovery, 'issue24-release-gate.json', self.rg)
                    self.assertFalse(self.result()['generic_linux_accepted'])
            self.rg['critical_scenarios'][name] = 'Passed'

    def test_missing_case_even_if_self_reported_expected_reduced(self):
        self.results['passed_cases'].pop()
        self.results['expected_cases'] = self.results['passed_cases'][:]
        self.sync_packet()
        self.assertFalse(self.result()['generic_linux_accepted'])

    def test_incomplete(self):
        self.results['complete'] = False
        self.sync_packet()
        self.assertFalse(self.result()['generic_linux_accepted'])

    def test_mismatch_and_missing_matrix(self):
        changes = [('commit.txt', 'e' * 40), ('installed-binary.sha256', 'e' * 64 + '  /usr/bin/manyfw\n'),
                   ('source-manifest.json', '{}'), ('vm-down.log', 'failed'), ('evidence.json', '{bad')]
        for name, content in changes:
            path = self.packet / name
            original = path.read_bytes()
            with self.subTest(name=name):
                path.write_text(content)
                self.checksums()
                self.assertFalse(self.result()['generic_linux_accepted'])
                path.unlink()
                self.assertFalse(self.result()['generic_linux_accepted'])
            path.write_bytes(original)
            self.checksums()

    def test_corrupt_checksum(self):
        (self.packet / 'commit.txt').write_text('c' * 40 + '\n\n')
        self.assertFalse(self.result()['generic_linux_accepted'])

    def test_producer_false_overrides_complete_case_ledger(self):
        path = self.packet / 'gate.json'
        gate = json.loads(path.read_text())
        gate['packet_eligible'] = False
        self.write(self.packet, path.name, gate)
        self.checksums()
        self.assertFalse(self.result()['generic_linux_accepted'])

    def test_recovery_and_packet_eligibility_metadata_must_be_consistent(self):
        cases = [
            (self.recovery, 'issue24-release-gate.json', 'recovery_eligible', False),
            (self.recovery, 'issue24-release-gate.json', 'release_eligible', True),
            (self.packet, 'gate.json', 'release_eligible', True),
        ]
        for root, name, key, value in cases:
            with self.subTest(name=name, key=key):
                gate_path = root/name
                original = json.loads(gate_path.read_text())
                changed = dict(original)
                changed[key] = value
                self.write(root, name, changed)
                if root == self.packet:
                    self.checksums()
                self.assertFalse(self.result()['generic_linux_accepted'])
                self.write(root, name, original)
                if root == self.packet:
                    self.checksums()
        original = json.loads((self.recovery/'issue24-release-gate.json').read_text())
        changed = dict(original)
        changed['compatibility_scenarios'] = {}
        self.write(self.recovery, 'issue24-release-gate.json', changed)
        self.assertFalse(self.result()['generic_linux_accepted'])
        self.write(self.recovery, 'issue24-release-gate.json', original)

    def test_unknown_offload_or_bypass_scope_blocks_evidence_gate(self):
        original = self.results['limitations']
        self.results['limitations'] = {}
        self.sync_packet()
        result = self.result()
        self.assertFalse(result['evidence_gates_passed'])
        self.assertTrue(any('unsupported/offload limitations' in item
                            for item in result['blockers']))
        self.results['limitations'] = original
        self.sync_packet()

    def test_archive_and_run_log_required(self):
        for name in ('guest-artifacts.tar.gz', 'run.log'):
            with self.subTest(name=name):
                path = self.packet / name
                original = path.read_bytes()
                path.unlink()
                self.assertFalse(self.result()['generic_linux_accepted'])
                self.checksums()
                self.assertFalse(self.result()['generic_linux_accepted'])
                path.write_bytes(original)
                self.checksums()

    def test_invalid_archive_even_with_fresh_checksum(self):
        (self.packet / 'guest-artifacts.tar.gz').write_bytes(b'corrupted')
        self.checksums()
        self.assertFalse(self.result()['generic_linux_accepted'])

    def test_every_checksum_entry_is_verified(self):
        path = self.packet / 'previously-unread.bin'
        path.write_bytes(b'original')
        self.checksums()
        path.write_bytes(b'corrupted')
        self.assertFalse(self.result()['generic_linux_accepted'])
        path.unlink()
        self.assertFalse(self.result()['generic_linux_accepted'])

    def test_checksum_unsafe_paths_and_symlinks(self):
        for name in ('../outside', '/absolute', 'linked', 'linked-dir/file'):
            with self.subTest(name=name):
                self.checksums()
                if name == 'linked':
                    (self.packet / name).symlink_to(self.recovery / 'vm-down.log')
                if name == 'linked-dir/file':
                    (self.packet / 'linked-dir').symlink_to(self.recovery, target_is_directory=True)
                with (self.packet / 'SHA256SUMS').open('a') as stream:
                    stream.write('a' * 64 + '  ' + name + '\n')
                self.assertFalse(self.result()['generic_linux_accepted'])
                for link in ('linked', 'linked-dir'):
                    if (self.packet / link).is_symlink():
                        (self.packet / link).unlink()

    def test_archive_unsafe_members(self):
        for name in ('../outside', '/absolute'):
            with self.subTest(name=name):
                self.archive({name: b'bad'})
                self.checksums()
                self.assertFalse(self.result()['generic_linux_accepted'])
        self.archive()
        with tarfile.open(self.packet / 'guest-artifacts.tar.gz', 'w:gz') as archive:
            member = tarfile.TarInfo('symlink')
            member.type = tarfile.SYMTYPE
            member.linkname = 'evidence.json'
            archive.addfile(member)
        self.checksums()
        self.assertFalse(self.result()['generic_linux_accepted'])

    def test_missing_wire_and_rules_evidence(self):
        for suffix in ('', '-nft'):
            name = 'Tcp-Allow' + suffix
            original = self.results['cases'].pop(name)
            self.sync_packet()
            self.assertFalse(self.result()['generic_linux_accepted'])
            self.results['cases'][name] = original

    def test_archived_ruleset_reference_must_exist(self):
        self.results['cases']['Tcp-Allow-rulesets'] = {'applied': 'missing.applied.nft.json'}
        self.sync_packet()
        self.assertFalse(self.result()['generic_linux_accepted'])

    def test_archive_evidence_inconsistent_with_results(self):
        self.results['cases']['Tcp-Allow']['outcome'] = 'drop'
        self.archive()
        self.checksums()
        self.assertFalse(self.result()['generic_linux_accepted'])

    def test_case_outcome_and_reject_wire_must_match_contract(self):
        self.results['cases']['Tcp-Allow']['outcome'] = 'drop'
        self.sync_packet()
        self.assertFalse(self.result()['generic_linux_accepted'])
        self.results['cases']['Tcp-Allow']['outcome'] = 'allow'
        self.results['cases']['Tcp-Reject']['wire_events'] = []
        self.sync_packet()
        self.assertFalse(self.result()['generic_linux_accepted'])

    def test_production_inventory_covers_non_rust_tracked_and_untracked_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            acceptance.subprocess.run(['git', 'init', '-q', directory], check=True)
            for name in ('Cargo.toml', 'Cargo.lock', 'crates/demo/build.rs',
                         'crates/demo/data.txt', '.cargo/config.toml', 'docs/example.md'):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('test only')
            acceptance.subprocess.run(['git', '-C', directory, 'add', 'Cargo.toml'], check=True)
            # Bypass only this test's inventory mock; the function itself is tested.
            actual = REAL_INVENTORY(root)
            self.assertEqual(actual, {'Cargo.toml', 'Cargo.lock', 'crates/demo/build.rs',
                                      'crates/demo/data.txt', '.cargo/config.toml'})

    def test_the_gates_read_the_inventory_of_the_repository_root(self):
        # Run 48368177532: the gates listed tests/integration instead of the
        # repository, so the inventory was empty and every manifest mismatched.
        root = acceptance.REPOSITORY_ROOT
        self.assertTrue((root / 'Cargo.toml').is_file())
        self.assertTrue((root / '.git').exists())
        inventory = REAL_INVENTORY(root)
        self.assertIn('Cargo.toml', inventory)
        self.assertIn('crates/manyfw-core/Cargo.toml', inventory)
        source = pathlib.Path(acceptance.__file__).read_text(encoding='utf-8')
        self.assertNotIn('production_inventory(pathlib.Path(__file__)', source)

    def test_reject_wrong_code_fails_for_each_family(self):
        for name, wrong_code, correct_code in (('Tcp-Reject', 4, 3),
                                                ('Tcp-ipv6-Reject', 3, 4)):
            with self.subTest(name=name):
                event = self.results['cases'][name]['wire_events'][0]
                event['icmp_code'] = wrong_code
                self.sync_packet()
                result = self.result()
                self.assertFalse(result['generic_linux_accepted'])
                self.assertIn('missing reject wire proof: ' + name, result['blockers'])
                event['icmp_code'] = correct_code

    def test_producer_reject_json_accepted_for_both_families(self):
        # Synthetic producer-shaped JSON, checked against the producer's actual
        # pure verifier as well as the aggregate; no guest/runtime claim.
        source = (pathlib.Path(__file__).parent.parent / 'guest' / 'issue24-linux-packet-guest.py').read_text()
        method = next(n for n in ast.walk(ast.parse(source)) if isinstance(n, ast.FunctionDef)
                      and n.name == 'verify_reject')
        method.decorator_list = []
        namespace = {}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])),
                     '<producer reject verifier>', 'exec'), namespace)
        for name, ipv6, payload in (
            ('Tcp-Reject', False,
             '{"outcome":"reject","wire_events":[{"kind":"icmp-unreachable","icmp_type":3,"icmp_code":3}]}'),
            ('Tcp-ipv6-Reject', True,
             '{"outcome":"reject","wire_events":[{"kind":"icmpv6-unreachable","icmp_type":1,"icmp_code":4}]}'),
        ):
            value = json.loads(payload)
            namespace['verify_reject'](value, ipv6)
            self.results['cases'][name] = value
        self.sync_packet()
        result = self.result()
        self.assertTrue(result['evidence_gates_passed'], result)
        self.assertFalse(result['generic_linux_accepted'])

    def test_identical_truncated_production_manifests(self):
        for missing in ('Cargo.toml', 'crates/demo/src/main.rs', 'crates/demo/build.rs',
                        'crates/demo/policy.template'):
            with self.subTest(missing=missing):
                for root in (self.recovery, self.packet):
                    contract = (acceptance.RECOVERY_CONTRACT if root == self.recovery
                                else acceptance.PACKET_CONTRACT)
                    self.write(root, 'source-manifest.json', {'contract_version': contract,
                               'sources': [{'path': p, 'sha256': 'a' * 64}
                                           for p in self.inventory if p != missing]})
                self.checksums()
                self.assertFalse(self.result()['generic_linux_accepted'])

    def test_required_packet_ledger_matches_producer_without_running_it(self):
        source = (pathlib.Path(__file__).parent.parent / 'guest' / 'issue24-linux-packet-guest.py').read_text()
        tree = ast.parse(source)
        method = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)
                      and n.name == 'expected_cases')
        method.decorator_list = []
        namespace = {}
        exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])),
                     '<expected packet cases>', 'exec'), namespace)
        self.assertEqual(acceptance.packet_cases(), namespace['expected_cases']())

    def test_each_missing_seam3_scenario_blocks(self):
        self.assertTrue(self.result()['evidence_gates_passed'])
        for name in sorted(acceptance.SEAM3_RECOVERY):
            with self.subTest(name=name):
                reduced = {n: 'Passed' for n in acceptance.RECOVERY if n != name}
                (self.recovery / 'status.tsv').write_text(
                    ''.join(f'{n}\t{s}\n' for n, s in reduced.items()))
                gate = dict(self.rg, critical_scenarios=dict(reduced, harness_completion='Passed'))
                self.write(self.recovery, 'issue24-release-gate.json', gate)
                result = self.result()
                self.assertFalse(result['evidence_gates_passed'])
                self.assertIn('recovery scenario not passed: ' + name, result['blockers'])

    def test_previous_recovery_contract_is_refused(self):
        manifest = json.loads((self.recovery / 'source-manifest.json').read_text())
        manifest['contract_version'] = 'issue24-linux-packets-v3'
        self.write(self.recovery, 'source-manifest.json', manifest)
        self.write(self.recovery, 'issue24-release-gate.json',
                   dict(self.rg, contract_version='issue24-linux-packets-v3'))
        self.assertFalse(self.result()['evidence_gates_passed'])

    # The production recovery suite runs as shards on separate guests; the
    # gate accepts only the union of every shard's evidence.
    def shard_dirs(self, **overrides):
        """One evidence directory per shard, as the sharded suite writes them."""
        plan = acceptance.shard_plan()
        roots = {}
        for shard in plan.SHARDS:
            root = pathlib.Path(self.temp.name) / f'shard-{shard}'
            shutil.rmtree(root, ignore_errors=True)
            root.mkdir()
            for name in ('vm-down.log', 'source-manifest.json', 'installed-binary.sha256'):
                shutil.copy(self.recovery / name, root / name)
            owned = plan.scenarios(shard)
            if acceptance.OBSERVED_APPLY_MARK in owned:
                # The guest that observed the host archived both kinds of
                # check-only batch (as the shim tags them).
                (root / 'production-nft-batches.txt').write_text(
                    'CHECK-PROBE {"nftables":[]}\nCHECK-OWNED {"nftables":[]}\n'
                    '{"nftables":[]}\n')
            (root / 'status.tsv').write_text(''.join(f'{name}\tPassed\n' for name in owned))
            gate = dict(self.rg, shard=shard, critical_scenarios=dict(
                {name: 'Passed' for name in owned}, harness_completion='Passed'))
            self.write(root, 'issue24-release-gate.json', gate)
            (root / 'metadata.txt').write_text(
                f'recovery_shard={shard}\ncandidate_commit=' + 'c' * 40
                + '\nbinary_sha256=' + 'b' * 64 + '\n')
            roots[shard] = root
        return roots

    def sharded(self, roots):
        return acceptance.aggregate(list(roots.values()), self.packet)

    def test_sharded_recovery_evidence_is_accepted_as_a_complete_union(self):
        roots = self.shard_dirs()
        result = self.sharded(roots)
        self.assertTrue(result['evidence_gates_passed'], result['blockers'])
        self.assertEqual(result['recovery_shards'], sorted(roots))
        only = acceptance.aggregate_recovery(list(roots.values()), 'c' * 40)
        self.assertTrue(only['recovery_evidence_gates_passed'], only['blockers'])

    def observed_apply_root(self, **batches):
        roots = self.shard_dirs()
        root = roots['observed-apply']
        if batches:
            (root / 'production-nft-batches.txt').write_text(batches['text'])
        else:
            (root / 'production-nft-batches.txt').unlink()
        return roots

    def test_observed_apply_evidence_needs_both_kinds_of_check_only_batch(self):
        probe = 'CHECK-PROBE {"nftables":[]}\n'
        owned = 'CHECK-OWNED {"nftables":[]}\n'
        production = '{"nftables":[]}\n'
        self.assertTrue(self.sharded(self.observed_apply_root(text=probe + owned + production))
                        ['evidence_gates_passed'])
        for label, text in {
            'only probes': probe + production,
            'only owned checks': owned + production,
            'the old tag': 'CHECK-ONLY {"nftables":[]}\n' + production,
            'a tag that is not at the start of a line': ' ' + probe + ' ' + owned + production,
            'none': production,
        }.items():
            with self.subTest(label):
                result = self.sharded(self.observed_apply_root(text=text))
                self.assertFalse(result['evidence_gates_passed'], label)
        with self.subTest('no archive'):
            self.assertFalse(self.sharded(self.observed_apply_root())['evidence_gates_passed'])

    def test_the_other_shards_need_no_check_only_batch(self):
        roots = self.shard_dirs()
        for shard, root in roots.items():
            if shard != 'observed-apply':
                self.assertFalse((root / 'production-nft-batches.txt').exists(), shard)
        self.assertTrue(self.sharded(roots)['evidence_gates_passed'])

    def test_a_missing_recovery_shard_blocks_the_union(self):
        roots = self.shard_dirs()
        gone = next(iter(roots))
        del roots[gone]
        for result in (self.sharded(roots),
                       acceptance.aggregate_recovery(list(roots.values()))):
            self.assertEqual(result['blockers'], ['missing recovery shard evidence: ' + gone])

    def test_a_failed_or_incomplete_shard_blocks_the_union(self):
        for shard in acceptance.shard_plan().SHARDS:
            with self.subTest(shard=shard, defect='mark'):
                roots = self.shard_dirs()
                name = acceptance.shard_plan().scenarios(shard)[0]
                (roots[shard] / 'status.tsv').write_text(
                    (roots[shard] / 'status.tsv').read_text().replace(
                        name + '\tPassed', name + '\tFailed'))
                self.assertIn('recovery scenario not passed: ' + name,
                              self.sharded(roots)['blockers'])
            with self.subTest(shard=shard, defect='harness'):
                roots = self.shard_dirs()
                gate = json.loads((roots[shard] / 'issue24-release-gate.json').read_text())
                gate['critical_scenarios']['harness_completion'] = 'NotRun'
                self.write(roots[shard], 'issue24-release-gate.json', gate)
                self.assertIn('additional recovery critical scenario not passed',
                              self.sharded(roots)['blockers'])
            with self.subTest(shard=shard, defect='teardown'):
                roots = self.shard_dirs()
                gate = json.loads((roots[shard] / 'issue24-release-gate.json').read_text())
                self.write(roots[shard], 'issue24-release-gate.json',
                           dict(gate, teardown='diagnostic-retained'))
                self.assertEqual(self.sharded(roots)['blockers'],
                                 ['guest not destroyed: ' + str(roots[shard])])

    def test_a_shard_from_another_commit_binary_or_sources_blocks_the_union(self):
        roots = self.shard_dirs()
        victim = roots['core']
        metadata = (victim / 'metadata.txt').read_text()
        (victim / 'metadata.txt').write_text(metadata.replace('c' * 40, 'e' * 40))
        self.assertTrue(any('different commits' in blocker
                            for blocker in self.sharded(roots)['blockers']))
        # Every shard agrees but not with the commit the run was dispatched on.
        roots = self.shard_dirs()
        for root in roots.values():
            (root / 'metadata.txt').write_text(
                (root / 'metadata.txt').read_text().replace('c' * 40, 'e' * 40))
        result = acceptance.aggregate_recovery(list(roots.values()), 'c' * 40)
        self.assertEqual(result['blockers'], ['recovery evidence is not from the expected commit'])
        roots = self.shard_dirs()
        (roots['v2-docker-source'] / 'metadata.txt').write_text(
            (roots['v2-docker-source'] / 'metadata.txt').read_text().replace('b' * 64, 'f' * 64))
        (roots['v2-docker-source'] / 'installed-binary.sha256').write_text('f' * 64 + '  /usr/bin/manyfw\n')
        self.assertTrue(any('different binaries' in blocker
                            for blocker in self.sharded(roots)['blockers']))
        roots = self.shard_dirs()
        manifest = json.loads((roots['core'] / 'source-manifest.json').read_text())
        manifest['sources'][0]['sha256'] = '9' * 64
        self.write(roots['core'], 'source-manifest.json', manifest)
        self.assertTrue(any('different production source manifests' in blocker
                            for blocker in self.sharded(roots)['blockers']))

    def test_shard_evidence_must_be_unambiguous_and_match_its_plan(self):
        roots = self.shard_dirs()
        # The same shard twice.
        twice = list(roots.values()) + [roots['core']]
        self.assertEqual(acceptance.aggregate(twice, self.packet)['blockers'],
                         ['duplicate recovery shard evidence: core'])
        # An unsharded run mixed with shards.
        mixed = list(roots.values()) + [self.recovery]
        self.assertEqual(acceptance.aggregate(mixed, self.packet)['blockers'],
                         ['unsharded recovery evidence cannot be mixed with shard evidence'])
        # A shard that claims another shard's marks, or drops its own.
        for change in ('claims', 'drops'):
            roots = self.shard_dirs()
            gate = json.loads((roots['core'] / 'issue24-release-gate.json').read_text())
            if change == 'claims':
                gate['critical_scenarios']['v2_nat_timeout_rollback'] = 'Passed'
            else:
                del gate['critical_scenarios']['partial_apply']
            self.write(roots['core'], 'issue24-release-gate.json', gate)
            self.assertTrue(any('recovery scenario not passed' in blocker
                                or 'reports marks other than its own' in blocker
                                for blocker in self.sharded(roots)['blockers']), change)
        # A shard name the plan does not have.
        roots = self.shard_dirs()
        gate = json.loads((roots['core'] / 'issue24-release-gate.json').read_text())
        self.write(roots['core'], 'issue24-release-gate.json', dict(gate, shard='bogus'))
        self.assertEqual(self.sharded(roots)['blockers'], ['unknown recovery shard: bogus'])
        # The metadata and the gate must name the same shard.
        roots = self.shard_dirs()
        (roots['core'] / 'metadata.txt').write_text(
            (roots['core'] / 'metadata.txt').read_text().replace(
                'recovery_shard=core', 'recovery_shard=v2-nat'))
        self.assertEqual(self.sharded(roots)['blockers'],
                         ['recovery shard metadata disagrees with its gate: core'])

    def test_a_required_scenario_owned_by_no_shard_blocks_the_union(self):
        plan = acceptance.shard_plan()
        dropped = plan.SHARDS['v2-docker-source']['scenarios'][0]
        shards = dict(plan.SHARDS)
        shards['v2-docker-source'] = dict(
            shards['v2-docker-source'],
            scenarios=tuple(n for n in shards['v2-docker-source']['scenarios'] if n != dropped))
        # The shards ran under a plan that forgot a required scenario.
        with mock.patch.object(plan, 'SHARDS', shards), \
                mock.patch.object(acceptance, 'shard_plan', return_value=plan):
            result = self.sharded(self.shard_dirs())
        self.assertIn('owned by no shard', ' '.join(result['blockers']))
        self.assertIn(dropped, ' '.join(result['blockers']))

    def test_the_downloaded_artifact_root_of_a_shard_is_accepted(self):
        roots = self.shard_dirs()
        wrapped = []
        for shard, root in roots.items():
            outer = pathlib.Path(self.temp.name) / f'artifact-{shard}'
            outer.mkdir()
            root.rename(outer / 'issue24-production-mfw-test')
            wrapped.append(outer)
        result = acceptance.aggregate_recovery(wrapped)
        self.assertTrue(result['recovery_evidence_gates_passed'], result['blockers'])
        empty = pathlib.Path(self.temp.name) / 'artifact-empty'
        empty.mkdir()
        self.assertFalse(acceptance.aggregate_recovery([empty])['recovery_evidence_gates_passed'])


class RecoverySuiteContractTests(unittest.TestCase):
    """The aggregator and the production suite must agree on the contract."""

    KVM = pathlib.Path(__file__).resolve().parents[1]
    SUITE = KVM / 'suites' / 'production-recovery.sh'
    LIBRARY = KVM / 'lib' / 'docker-forward-recovery.sh'
    V2_LIBRARY = KVM / 'lib' / 'v2-forward.sh'
    V2_OUTPUT_LIBRARY = KVM / 'lib' / 'v2-output.sh'
    V2_NAT_LIBRARY = KVM / 'lib' / 'v2-nat.sh'
    V2_DOCKER_SOURCE_LIBRARY = KVM / 'lib' / 'v2-docker-source.sh'

    def suite_text(self):
        return self.SUITE.read_text(encoding='utf-8')

    def suite_critical(self):
        text = self.suite_text()
        start = text.index('critical = [')
        body = text[start + len('critical = '):text.index(']\n', start) + 1]
        lines = [line.split('#', 1)[0] for line in body.splitlines()]
        return ast.literal_eval('\n'.join(lines))

    def marked_scenarios(self):
        text = (self.suite_text() + self.LIBRARY.read_text(encoding='utf-8')
                + self.V2_LIBRARY.read_text(encoding='utf-8')
                + self.V2_OUTPUT_LIBRARY.read_text(encoding='utf-8')
                + self.V2_NAT_LIBRARY.read_text(encoding='utf-8')
                + self.V2_DOCKER_SOURCE_LIBRARY.read_text(encoding='utf-8'))
        marked = set(re.findall(r'^\s*mark ([a-z0-9_]+) Passed$', text, re.M))
        per_mode = re.findall(r'mark "([a-z0-9_]+)_\$mode" Passed', text)
        modes = set(re.findall(r'^\s*(?:seam3|v2)_[a-z_]+ (nftables|iptables)$', text, re.M))
        marked.update(f'{prefix}_{mode}' for prefix in per_mode for mode in modes)
        if 'mark "${name}_reload_preserves_manyfw" Passed' in text:
            marked.update(f'{manager}_reload_preserves_manyfw' for manager in
                          re.findall(r'^manager_reload_preserves ([a-z]+) ', text, re.M))
        return marked

    def test_suite_writes_the_recovery_contract_version(self):
        versions = set(re.findall(r'issue24-linux-packets-v\d+', self.suite_text()))
        self.assertEqual(versions, {acceptance.RECOVERY_CONTRACT})

    def test_required_recovery_scenarios_are_suite_critical(self):
        critical = self.suite_critical()
        self.assertEqual(len(critical), len(set(critical)))
        self.assertEqual(acceptance.RECOVERY - set(critical), set())
        self.assertTrue(acceptance.SEAM3_RECOVERY <= acceptance.RECOVERY)

    def test_every_seam3_scenario_is_marked_by_the_suite(self):
        self.assertEqual(acceptance.SEAM3_RECOVERY - self.marked_scenarios(), set())

    def test_issue55_scenarios_are_required_critical_and_marked(self):
        self.assertTrue(acceptance.ISSUE55_RECOVERY <= acceptance.RECOVERY)
        self.assertEqual(acceptance.ISSUE55_RECOVERY - set(self.suite_critical()), set())
        self.assertEqual(acceptance.ISSUE55_RECOVERY - self.marked_scenarios(), set())

    def test_v2_forward_scenarios_are_required_critical_and_marked(self):
        self.assertTrue(acceptance.V2_FORWARD_RECOVERY <= acceptance.RECOVERY)
        self.assertEqual(acceptance.V2_FORWARD_RECOVERY - set(self.suite_critical()), set())
        self.assertEqual(acceptance.V2_FORWARD_RECOVERY - self.marked_scenarios(), set())

    def test_v2_output_scenarios_are_required_critical_and_marked(self):
        self.assertTrue(acceptance.V2_OUTPUT_RECOVERY <= acceptance.RECOVERY)
        self.assertEqual(acceptance.V2_OUTPUT_RECOVERY - set(self.suite_critical()), set())
        self.assertEqual(acceptance.V2_OUTPUT_RECOVERY - self.marked_scenarios(), set())
        # The library is sourced, and its scenario run, by the suite.
        text = self.suite_text()
        self.assertIn('source "$KVM_DIR/lib/v2-output.sh"', text)
        self.assertRegex(text, r'(?m)^v2_output_deny_scenario$')
        # The confirmed checkpoint with the output chain is restored too.
        self.assertIn('v2_output_checkpoint_rollback', acceptance.V2_OUTPUT_RECOVERY)
        # The egress verdicts come from the tested classifier, never from a
        # shell pattern over the probe's output.
        library = self.V2_OUTPUT_LIBRARY.read_text(encoding='utf-8')
        self.assertIn('"$KVM_DIR/lib/output-egress.py"', library)
        self.assertNotIn('ConnectionRefusedError', library)

    def test_v2_nat_scenarios_are_required_critical_and_marked(self):
        self.assertTrue(acceptance.V2_NAT_RECOVERY <= acceptance.RECOVERY)
        self.assertEqual(acceptance.V2_NAT_RECOVERY - set(self.suite_critical()), set())
        self.assertEqual(acceptance.V2_NAT_RECOVERY - self.marked_scenarios(), set())
        text = self.suite_text()
        self.assertIn('source "$KVM_DIR/lib/v2-nat.sh"', text)
        self.assertRegex(text, r'(?m)^v2_nat_scenario$')
        # The producer is built, recorded, and installed with the candidate.
        self.assertIn('--bin nat-bundle', text)
        self.assertIn('nat_bundle_sha256=', text)
        library = self.V2_NAT_LIBRARY.read_text(encoding='utf-8')
        # Refusals are proved before mutation: the owned table is compared.
        self.assertIn('assert_same_json_ignoring_counters', library)
        # The first-mapping proof keeps its control and its counter check.
        self.assertIn('shadow-control', library)
        self.assertIn('v2_nat_foreign_counter', library)

    def test_observed_apply_scenarios_are_required_critical_and_marked(self):
        scenarios = acceptance.OBSERVED_APPLY_RECOVERY
        self.assertTrue(scenarios <= acceptance.RECOVERY)
        self.assertEqual(scenarios - set(self.suite_critical()), set())
        self.assertEqual(scenarios - self.marked_scenarios(), set())
        self.assertIn(acceptance.OBSERVED_APPLY_MARK, scenarios)
        text = self.suite_text()
        self.assertIn('source "$KVM_DIR/lib/observed-apply.sh"', text)
        for call in ('observed_plan_bare_host_scenario', 'observed_apply_bare_host_scenario',
                     'observed_plan_dry_run_scenario', 'observed_apply_docker_scenario iptables',
                     'observed_apply_docker_scenario nftables'):
            self.assertRegex(text, rf'(?m)^\s*{call}$')
        # The shard's own evidence is searched for both check-only kinds, and
        # the gate requires them too.
        self.assertIn('observed-plan.py" check-count', text)
        self.assertIn("CHECK-${check_kind^^}", text)
        self.assertEqual(acceptance.CHECK_ONLY_TAGS, ('CHECK-PROBE ', 'CHECK-OWNED '))

    def test_v2_docker_source_scenarios_are_required_critical_and_marked(self):
        scenarios = acceptance.V2_DOCKER_SOURCE_RECOVERY
        self.assertTrue(scenarios <= acceptance.RECOVERY)
        self.assertEqual(scenarios - set(self.suite_critical()), set())
        self.assertEqual(scenarios - self.marked_scenarios(), set())
        text = self.suite_text()
        self.assertIn('source "$KVM_DIR/lib/v2-docker-source.sh"', text)
        self.assertRegex(text, r'(?m)^v2_docker_source_scenario$')
        # The producer is built, recorded, and installed with the candidate.
        self.assertIn('--bin docker-source-bundle', text)
        self.assertIn('docker_source_bundle_sha256=', text)
        self.assertIn('/usr/local/bin/docker-source-bundle', text)
        # The packaged docker-sync unit is installed, its batches routed
        # through the shim, and stopped by the cleanup.
        self.assertIn('packaging/systemd/manyfw-docker-sync.service', text)
        self.assertIn('manyfw-docker-sync.service.d/test-nft-path.conf', text)
        self.assertIn("record_cleanup_failure 'stop the ManyFW docker-sync service'", text)
        self.assertIn('v2_src_restore_daemon', text)
        library = self.V2_DOCKER_SOURCE_LIBRARY.read_text(encoding='utf-8')
        # The probes run in the containers' namespaces (also with dockerd
        # stopped), judged by the shared probe helper.
        self.assertIn('nsenter "--net=/proc/$pid/ns/net"', library)
        self.assertIn('"$v2_nat_probe_helper" classify', library)
        # Each step waits for docker-sync's set, never a fixed sleep alone.
        for step in ('pending', 'reused', 'readdressed',
                     'daemon-restarted',
                     'service-restarted',
                     'service-expiry-filled', 'service-expired-restarted',
                     'replacement-refilled'):
            self.assertIn(f'v2_src_wait_elements "$name-{step}"', library)
        # The other container on the same network is probed denied, and a
        # timeout rollback restores the checkpoint exactly.
        self.assertIn('v2_src_expect closed "$name-other-host"', library)
        self.assertIn('v2_src_expect closed "$name-other-backend"', library)
        self.assertIn('assert_same_json_ignoring_counters', library)
        # The checkpoint rollback compares declarations, elements excluded.
        self.assertIn('v2_src_assert_same_declarations', library)
        self.assertIn('cleaned.pop("elem", None)', library)
        # The service's own end (audit H1): stopped (SIGTERM) and killed
        # (SIGKILL, Restart= held off so it is observable, the result must be
        # a signal): in both nothing deletes, the pair expires on its own,
        # and the denied probes follow. The drop-in is removed by the suite's
        # cleanup.
        self.assertIn('systemctl stop manyfw-docker-sync.service', library)
        self.assertIn('systemctl kill --signal=SIGKILL --kill-whom=main manyfw-docker-sync.service', library)
        self.assertIn('Restart=no', library)
        self.assertIn('[[ "$result" == signal ]]', library)
        self.assertIn('stop requested; the docker: source sets expire within the element timeout', library)
        self.assertNotIn('emptied the docker: source sets', library)
        self.assertNotIn('docker-sync --flush)', library)
        self.assertNotIn('v2_src_disable_stop_post', library)
        for step in ('service-stopped', 'service-expired', 'daemon-stopped'):
            for target in ('host', 'backend'):
                self.assertIn(f'v2_src_expect closed "$name-{step}-{target}"', library)
        self.assertIn('v2_src_allow_restart', text)
        # The Docker daemon stop and the service stop empty the pair by
        # expiry only, within the element timeout plus a margin.
        for step in ('daemon-stopped', 'service-stopped', 'service-expired', 'after-removal'):
            self.assertIn(f'v2_src_wait_elements_within "$name-{step}" "" "$(scaled 50)"', library)
        # The kernel-enforced lifetime: with restarts held off, the killed
        # watcher's pair empties by itself, and the journal since the kill
        # reports nothing emptied, flushed, or deleted.
        self.assertIn('something emptied or deleted after the kill', library)
        # The journal must be readable (never read as "no flush"), and the
        # expiry is timed on the guest's clock against the last lease.
        self.assertNotIn('--since "$since" >"$evidence/$name-service-expired-docker-sync.log" 2>&1 || true', library)
        self.assertNotRegex(library, r'--output=cat --lines=200 >[^\n]*\|\| true')
        # The lease and the guest clock are sampled in one guest call only
        # after the writer is confirmed gone (a renewal cannot land after the
        # sample), never before the kill.
        self.assertIn('v2_src_wait_writer_gone "$name-service-expired"', library)
        self.assertIn('v2_src_lease_and_uptime', library)
        self.assertNotIn('v2_src_lease_left', library)
        self.assertNotIn('v2_src_guest_uptime', library)
        self.assertLess(
            library.index('v2_src_wait_writer_gone "$name-service-expired"'),
            library.index('sample=$(v2_src_lease_and_uptime)'),
        )
        self.assertLess(
            library.index('sample=$(v2_src_lease_and_uptime)'),
            library.index('v2_src_wait_elements_within "$name-service-expired"'),
        )
        self.assertIn('MainPID', library)
        self.assertIn('service-expired-timing.json', library)
        self.assertIn('lease - 3.0 <= elapsed <= lease + margin', library)
        # The lease sample reads the longest remaining lease across the PAIR.
        self.assertIn('for s in sets for e in s.get("elem", [])', library)
        # A healthy watcher keeps the container admitted without a gap on the
        # guest's real kernel: more than 60 s, a probe at least every 2 s
        # (every 0.5 s), zero failures, and the journal shows adds to both
        # sets of the pair.
        self.assertIn('v2_src_probe_continuously "$name-healthy" "$(scaled 70)"', library)
        self.assertIn('result["failures"] or result["longest_gap_seconds"] > 2.0', library)
        self.assertIn('time.sleep(max(0.0, 0.5 - (time.monotonic() - attempted)))', library)
        self.assertIn('for slot in _a _b; do', library)
        self.assertIn('no renewal reached the $slot set during the healthy window', library)
        # Nothing ever deletes: no stop hook, no `--flush` mode, no delete or
        # flush in the whole journal, and a proof the check can see an add.
        self.assertIn('systemctl show --property=ExecStopPost --value manyfw-docker-sync.service', library)
        self.assertIn('docker-sync --flush >"$evidence/$name-flush-mode.txt"', library)
        self.assertIn('the docker-sync journal reports a deletion or a flush', library)
        self.assertIn('the docker-sync journal shows no submitted add', library)
        # The owned layout the scenario asserts is a PAIR: both sets, and one
        # input and one forward rule per set.
        self.assertIn('[n[-2:] for n in names] != ["_a", "_b"]', library)
        self.assertIn('{"forward": ["a", "b"], "input": ["a", "b"]}', library)
        # The owned declaration the scenario asserts carries the timeout.
        self.assertIn('flags") != ["timeout"]', library)
        # The scenario network's bridge and docker0 are excluded as output
        # interface by the FORWARD allow (KVM run 47891106193).
        self.assertIn('excluded_destination_interfaces', library)
        self.assertIn('"oifname"', library)
        # The Docker daemon stop keeps the containers (live-restore).
        self.assertIn('config["live-restore"] = True', library)
        self.assertIn('systemctl stop docker.socket docker.service', library)
        # Exact network namespaces (stage-5 round-6 audit): web <- M (the same
        # identity) <- S (another identity), M stopped. The renewal stops for
        # the namespace reason, the pair empties by expiry, web is denied,
        # forward-check is not in sync, and the identity is read on the guest.
        self.assertIn('--network "container:$target"', library)
        self.assertIn('v2_src_run_in_namespace_of "$v2_src_chain_middle" "$web" "$web"', library)
        self.assertIn('v2_src_run_in_namespace_of "$v2_src_chain_sidecar" "issue65-src-chain-sidecar" "$v2_src_chain_middle"', library)
        self.assertIn('docker stop --time 1 "$v2_src_chain_middle"', library)
        self.assertIn("'not (renewing|admitting) .*network namespace'", library)
        self.assertIn('v2_src_wait_elements_within "$name-withheld" "" "$(scaled 50)"', library)
        self.assertIn('v2_src_expect closed "$name-withheld-host"', library)
        self.assertIn('v2_src_expect closed "$name-withheld-backend"', library)
        self.assertIn('report.get("status") not in ("unknown", "drifted") or sys.argv[2] != "1"', library)
        self.assertIn('v2_src_wait_elements "$name-readmitted" "$address"', library)
        self.assertIn('"/proc/$pid/cgroup"', library)
        self.assertIn('grep -qF -- "$id" "$evidence/$name-$who-cgroup.txt"', library)
        self.assertIn('if found["web"]["netns"] != found["sidecar"]["netns"]', library)
        self.assertIn('v2_src_namespace_chain "$name-namespace-chain"', library)
        # It runs after the never-deletes check (which reads the whole journal)
        # and before the checkpoint rollback.
        self.assertLess(library.index('v2_docker_source_never_deletes Passed'),
                        library.index('v2_docker_source_namespace_chain_withheld Passed'))
        self.assertLess(library.index('v2_docker_source_namespace_chain_withheld Passed'),
                        library.index('v2_docker_source_checkpoint_rollback Passed'))
        self.assertIn('"$v2_src_chain_sidecar" "$v2_src_chain_middle" \\\n        "$v2_src_allowed"', library)

    def test_the_packaged_docker_sync_units_have_no_deletion_hook(self):
        root = pathlib.Path(__file__).resolve().parents[4] / 'packaging'
        unit = (root / 'systemd' / 'manyfw-docker-sync.service').read_text(encoding='utf-8')
        # Nothing deletes an element (owner decision, 2026-12-09): no
        # ExecStopPost= and no `docker-sync --flush` anywhere in the units.
        self.assertIn('ExecStart=/usr/bin/manyfw docker-sync --watch', unit)
        self.assertIn('Restart=always', unit)
        self.assertNotRegex(unit, r'(?m)^ExecStopPost=')
        self.assertNotRegex(unit, r'(?m)^ExecStop=')
        self.assertNotIn('docker-sync --flush', ''.join(
            line for line in unit.splitlines(keepends=True) if not line.startswith('#')))
        openrc = (root / 'openrc' / 'manyfw-docker-sync').read_text(encoding='utf-8')
        self.assertNotRegex(openrc, r'(?m)^stop_post\(\)')
        self.assertNotIn('docker-sync --flush', ''.join(
            line for line in openrc.splitlines(keepends=True) if not line.lstrip().startswith('#')))
        # supervise-daemon never gives up respawning.
        self.assertRegex(openrc, r'(?m)^respawn_max=0$')
        # Both units document the bounded window and the upgrade handoff.
        for text in (unit, openrc):
            self.assertIn('owner decision, 2026-12-09', text)
            self.assertIn('Upgrade handoff', text)

    def test_submitter_death_scenario_is_required_and_marked(self):
        name = 'cli_kill_before_commit_kills_submitter'
        self.assertIn(name, acceptance.RECOVERY)
        self.assertIn(name, self.suite_critical())
        self.assertIn(name, self.marked_scenarios())


class SshProbeTimeoutTests(unittest.TestCase):
    probe_helper = (pathlib.Path(__file__).parent.parent / 'lib' / 'ssh-probe.sh')

    def classifies_as_expected_timeout(self, output):
        result = subprocess.run(
            ['bash', '-c', 'source "$1"; ssh_probe_is_expected_timeout "$2"',
             'ssh-probe-test', str(self.probe_helper), output],
            check=False, capture_output=True, text=True,
        )
        return result.returncode == 0

    def test_outer_timeout_is_retryable_but_never_acceptance_evidence(self):
        output = (
            'SSH_PROBE_STATUS=124\n'
            'Connection timed out during banner exchange\n'
        )
        result = subprocess.run(
            ['bash', '-c', 'source "$1"; ssh_probe_is_outer_timeout "$2" "$3"',
             'ssh-probe-test', str(self.probe_helper), '124', output],
            check=False, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0)
        self.assertFalse(self.classifies_as_expected_timeout(output))

        wrong_status = subprocess.run(
            ['bash', '-c', 'source "$1"; ssh_probe_is_outer_timeout "$2" "$3"',
             'ssh-probe-test', str(self.probe_helper), '255', output],
            check=False, capture_output=True, text=True,
        )
        self.assertNotEqual(wrong_status.returncode, 0)

    def test_outer_timeout_accepts_crlf_diagnostics_but_requires_marker(self):
        output = (
            'SSH_PROBE_STATUS=124\n'
            'Connection timed out during banner exchange\r\n'
        )
        result = subprocess.run(
            ['bash', '-c', 'source "$1"; ssh_probe_is_outer_timeout "$2" "$3"',
             'ssh-probe-test', str(self.probe_helper), '124', output],
            check=False, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0)

        missing_marker = subprocess.run(
            ['bash', '-c', 'source "$1"; ssh_probe_is_outer_timeout "$2" "$3"',
             'ssh-probe-test', str(self.probe_helper), '124',
             'Connection timed out during banner exchange\r\n'],
            check=False, capture_output=True, text=True,
        )
        self.assertNotEqual(missing_marker.returncode, 0)

    def test_outer_timeout_marker_only_survives_command_substitution(self):
        output = 'SSH_PROBE_STATUS=124'
        result = subprocess.run(
            ['bash', '-c', 'source "$1"; ssh_probe_is_outer_timeout "$2" "$3"',
             'ssh-probe-test', str(self.probe_helper), '124', output],
            check=False, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0)
        self.assertFalse(self.classifies_as_expected_timeout(output))

    def test_status_255_retry_retries_until_success(self):
        script = r'''
source "$1"
calls=0
fake_ssh() {
    calls=$((calls + 1))
    if [[ "$calls" -eq 1 ]]; then
        return 255
    fi
    return 0
}
ssh_retry_status_255 3 fake_ssh || exit 1
[[ "$calls" == 2 ]]
'''
        result = subprocess.run(
            ['bash', '-c', script, 'ssh-retry-test', str(self.probe_helper)],
            check=False, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_status_1_remote_command_failure_is_not_retried(self):
        script = r'''
source "$1"
calls=0
fake_ssh() {
    calls=$((calls + 1))
    return 1
}
ssh_retry_status_255 3 fake_ssh
status=$?
[[ "$status" == 1 && "$calls" == 1 ]]
'''
        result = subprocess.run(
            ['bash', '-c', script, 'ssh-retry-test', str(self.probe_helper)],
            check=False, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_requires_ssh_timeout_status_and_diagnostic(self):
        cases = [
            ('SSH timeout',
                'SSH_PROBE_STATUS=255\n'
                'Connection timed out during banner exchange\n'
                'Connection to 127.0.0.1 port 47423 timed out', True),
            ('SSH timeout with carriage-return diagnostics',
                'SSH_PROBE_STATUS=255\n'
                'Connection timed out during banner exchange\r\n'
                'Connection to 127.0.0.1 port 47423 timed out\r', True),
            ('embedded carriage return is not normalized',
                'SSH_PROBE_STATUS=255\n'
                'Connection timed out\r during banner exchange', False),
            ('outer timeout',
                'SSH_PROBE_STATUS=124\n'
                'Connection timed out during banner exchange', False),
            ('unrelated SSH failure',
                'SSH_PROBE_STATUS=255\n'
                'ssh: connect to host 127.0.0.1 port 47423: Connection refused', False),
            ('unrelated timeout wording',
                'SSH_PROBE_STATUS=255\n'
                'Connection to proxy tunnel timed out', False),
            ('status marker must precede diagnostics',
                'Connection timed out during banner exchange\n'
                'SSH_PROBE_STATUS=255', False),
            ('diagnostic without status',
                'Connection timed out during banner exchange', False),
        ]
        for name, output, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(self.classifies_as_expected_timeout(output), expected)


if __name__ == '__main__':
    unittest.main()
