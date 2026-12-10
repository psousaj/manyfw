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
          comment=None, verdict='accept', sport=40000):
    """One traced packet: prerouting, then ManyFW's FORWARD decision."""
    lines = [
        f'trace id {trace_id} inet issue65_trace pre packet: iif "{iif}" ip saddr {saddr} '
        f'ip daddr {daddr} ip protocol tcp tcp sport {sport} tcp dport {dport} tcp flags == syn',
        f'trace id {trace_id} inet issue65_trace pre rule meta nftrace set 1 (verdict continue)',
    ]
    if comment:
        lines += [
            f'trace id {trace_id} inet manyfw forward packet: iif "{iif}" oif "x" ip saddr {saddr} '
            f'ip daddr {forward_daddr or daddr} ip protocol tcp tcp sport {sport} '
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


def peer(trace_id='c3', iif=BRIDGE, comment='manyfw-exemption-v2-ipv4', verdict='accept'):
    return trace(trace_id, iif, PEER, CONTAINER, 8080, comment=comment, verdict=verdict)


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



class BridgeNetfilterTests(unittest.TestCase):
    """KVM run 47433417009: with Docker in native nftables mode bridge
    netfilter is off, and the peer's same-bridge connection never crossed the
    IP hooks. The peer probe is judged by the guest's measured setting."""

    def evaluate(self, lines, bridge_netfilter, peer_connected=True):
        return hook_trace.evaluate(lines, BRIDGE, PLANNED, CONTAINER, PEER,
                                   bridge_netfilter, peer_connected)

    def test_on_with_the_exemption_trace_passes(self):
        failures, notes = self.evaluate(published() + egress() + peer(), True)
        self.assertEqual(failures, [])
        self.assertTrue(any('routed through IP hooks (bridge netfilter on)' in n for n in notes))

    def test_on_without_a_peer_trace_fails(self):
        failures, _ = self.evaluate(published() + egress(), True)
        self.assertEqual(failures, ['peer: no traced packet of this probe'])

    def test_off_without_a_peer_trace_passes_as_bridge_local(self):
        failures, notes = self.evaluate(published() + egress(), False)
        self.assertEqual(failures, [])
        self.assertTrue(any('not routed through IP hooks (bridge netfilter off)' in n
                            for n in notes), notes)

    def test_off_with_a_peer_trace_is_judged_by_the_exemption(self):
        failures, notes = self.evaluate(published() + egress() + peer(), False)
        self.assertEqual(failures, [])
        self.assertTrue(any('routed through IP hooks (bridge netfilter off)' in n for n in notes))
        failures, _ = self.evaluate(published() + egress() + peer(
            comment='manyfw-forward-exception-v1-established-related'), False)
        self.assertTrue(any(failure.startswith('peer:') for failure in failures), failures)

    def test_a_manyfw_drop_fails_whatever_the_setting(self):
        for bridge_netfilter in (True, False):
            failures, _ = self.evaluate(
                published() + egress() + peer('p9', comment='manyfw-default-v1-x', verdict='drop'),
                bridge_netfilter)
            self.assertTrue(any('dropped by ManyFW' in failure for failure in failures),
                            (bridge_netfilter, failures))

    def test_a_peer_that_did_not_connect_fails_whatever_the_setting(self):
        for bridge_netfilter in (True, False):
            failures, _ = self.evaluate(published() + egress() + peer(), bridge_netfilter,
                                        peer_connected=False)
            self.assertIn('peer: the container-to-container probe did not connect', failures)

    def test_egress_is_judged_by_its_own_tuple(self):
        # A packet from the service port toward the planned source is a reply
        # of the published probe, even to port 18090: never the egress probe.
        reply = trace('r1', BRIDGE, CONTAINER, PLANNED, 18090,
                      comment='manyfw-exemption-v2-ipv4', sport=8080)
        failures, _ = self.evaluate(published() + reply + peer(), True)
        self.assertEqual(failures, ['egress: no traced packet of this probe'])
        # Egress is always routed: no exemption accept fails even with bridge
        # netfilter off.
        failures, _ = self.evaluate(
            published() + egress(comment='manyfw-forward-exception-v1-established-related'),
            False)
        self.assertTrue(any(failure.startswith('egress:') for failure in failures), failures)

    def test_the_command_line_requires_the_setting_and_prints_the_judgement(self):
        import contextlib
        import io
        import tempfile
        with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as handle:
            handle.write('\n'.join(published() + egress()))
        arguments = ['check-hook-trace.py', handle.name, BRIDGE, PLANNED, CONTAINER, PEER]
        with self.assertRaises(SystemExit):
            hook_trace.main(arguments)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            hook_trace.main(arguments + ['--bridge-netfilter=off', '--peer-connected=yes'])
        self.assertIn('not routed through IP hooks', output.getvalue())
        with self.assertRaises(SystemExit):
            hook_trace.main(arguments + ['--bridge-netfilter=on', '--peer-connected=yes'])
        pathlib.Path(handle.name).unlink()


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
