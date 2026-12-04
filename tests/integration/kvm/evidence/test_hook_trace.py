"""Synthetic `nft monitor trace` captures only; never runs a guest or firewall command."""
import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location(
    'hook_trace', pathlib.Path(__file__).with_name('check-hook-trace.py'))
hook_trace = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hook_trace)

BRIDGE = 'br-0123456789ab'
PLANNED = '198.18.51.2'
CONTAINER = '172.31.66.10'
PEER = '172.31.66.11'


def trace(trace_id, iif, saddr, daddr, dport, forward_daddr=None, forward_dport=None,
          comment=None, verdict='accept'):
    """One traced packet: prerouting, then ManyFW's FORWARD decision."""
    lines = [
        f'trace id {trace_id} inet issue65_trace pre packet: iif "{iif}" ip saddr {saddr} '
        f'ip daddr {daddr} ip protocol tcp tcp sport 40000 tcp dport {dport} tcp flags == syn',
        f'trace id {trace_id} inet issue65_trace pre rule meta nftrace set 1 (verdict continue)',
    ]
    if comment:
        lines += [
            f'trace id {trace_id} inet manyfw forward packet: iif "{iif}" oif "x" ip saddr {saddr} '
            f'ip daddr {forward_daddr or daddr} ip protocol tcp tcp sport 40000 '
            f'tcp dport {forward_dport or dport} tcp flags == syn',
            f'trace id {trace_id} inet manyfw forward rule meta nfproto ipv4 accept '
            f'comment "{comment}" (verdict {verdict})',
        ]
    return lines


def published(trace_id='a1', comment='manyfw-rule-v1-r1-forward', verdict='accept'):
    return trace(trace_id, 'mfw-host', PLANNED, '198.18.51.1', 18080, CONTAINER, 8080,
                 comment, verdict)


def egress(trace_id='b2', iif=BRIDGE, comment='manyfw-exemption-v2-ipv4'):
    return trace(trace_id, iif, CONTAINER, PLANNED, 18090, comment=comment)


def peer(trace_id='c3', iif=BRIDGE, comment='manyfw-exemption-v2-ipv4'):
    return trace(trace_id, iif, PEER, CONTAINER, 8080, comment=comment)


def check(lines):
    return hook_trace.check(lines, BRIDGE, PLANNED, CONTAINER, PEER)


class HookTraceTests(unittest.TestCase):
    def test_every_probe_with_its_own_verdict_passes(self):
        self.assertEqual(check(published() + egress() + peer()), [])

    def test_interleaved_lines_are_associated_by_trace_id(self):
        lines = [line for triple in zip(published(), egress(), peer()) for line in triple]
        lines += published()[3:] + egress()[3:] + peer()[3:]
        self.assertEqual(check(lines), [])

    def test_valid_published_and_egress_without_a_peer_trace_fails(self):
        failures = check(published() + egress())
        self.assertEqual(len(failures), 1, failures)
        self.assertIn('peer: no traced packet', failures[0])

    def test_a_peer_trace_accepted_by_another_rule_fails(self):
        failures = check(published() + egress() + peer(
            comment='manyfw-forward-exception-v1-established-related'))
        self.assertTrue(any(failure.startswith('peer:') for failure in failures), failures)

    def test_egress_not_arriving_on_the_bridge_fails(self):
        failures = check(published() + egress(iif='eth0') + peer())
        self.assertTrue(any(failure.startswith('egress:') for failure in failures), failures)

    def test_a_published_packet_accepted_by_the_exemption_fails(self):
        failures = check(published(comment='manyfw-exemption-v2-ipv4') + egress() + peer())
        self.assertTrue(any(failure.startswith('published:') for failure in failures), failures)

    def test_one_probe_cannot_stand_in_for_another(self):
        # Two egress traces and no peer: the second egress is still egress.
        failures = check(published() + egress('b2') + egress('d4'))
        self.assertTrue(any(failure.startswith('peer:') for failure in failures), failures)

    def test_a_dropped_probe_packet_fails(self):
        failures = check(published() + published('e5', 'manyfw-default-v1-x', 'drop')
                         + egress() + peer())
        self.assertTrue(any('dropped by ManyFW' in failure for failure in failures), failures)

    def test_untraced_capture_fails_for_every_probe(self):
        self.assertEqual(len(check([])), 3)



DOCKER0_PEER = '172.17.0.3'


def wildcard_published(trace_id='w1', comment='manyfw-rule-v1-r1-forward'):
    return trace(trace_id, 'mfw-host', PLANNED, '198.18.51.1', 18082, '172.17.0.2', 8080,
                 comment)


def excluded_peer(trace_id='x1', comment=None, verdict='accept'):
    # The peer on docker0 to a host address: not translated (Docker
    # excludes docker0), so not forwarded; or forwarded and accepted by
    # whatever rule `comment` names.
    return trace(trace_id, 'docker0', DOCKER0_PEER, '172.17.0.1', 18082, comment=comment,
                 verdict=verdict)


def check_wildcard(lines):
    return hook_trace.check_wildcard(lines, PLANNED, DOCKER0_PEER, 18082)


class WildcardTraceTests(unittest.TestCase):
    def test_published_allowed_and_excluded_peer_not_counted_passes(self):
        self.assertEqual(check_wildcard(wildcard_published() + excluded_peer()), [])
        # The peer's packet decided by another rule (the exemption) is fine.
        self.assertEqual(check_wildcard(
            wildcard_published() + excluded_peer(comment='manyfw-exemption-v2-ipv4')), [])

    def test_a_peer_packet_accepted_by_the_allow_fails(self):
        failures = check_wildcard(wildcard_published() + excluded_peer(
            comment='manyfw-rule-v1-r1-forward'))
        self.assertTrue(any(failure.startswith('excluded:') for failure in failures), failures)

    def test_an_untraced_peer_or_published_probe_fails(self):
        self.assertTrue(any(f.startswith('excluded:') for f in check_wildcard(wildcard_published())))
        self.assertTrue(any(f.startswith('published:') for f in check_wildcard(excluded_peer())))

    def test_a_published_probe_not_accepted_by_the_allow_fails(self):
        failures = check_wildcard(wildcard_published(comment='manyfw-exemption-v2-ipv4')
                                  + excluded_peer())
        self.assertTrue(any(failure.startswith('published:') for failure in failures), failures)


if __name__ == '__main__':
    unittest.main()
