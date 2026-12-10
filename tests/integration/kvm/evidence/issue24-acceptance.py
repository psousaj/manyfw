#!/usr/bin/env python3
"""Read-only evidence receipt, not architecture review or operational authorization.

Usage: issue24-acceptance.py [--expected-commit SHA] RECOVERY_DIR... PACKET_DIR OUTPUT_JSON
       issue24-acceptance.py --recovery-only [--expected-commit SHA] RECOVERY_DIR...

The production recovery suite runs as parallel shards, each on its own guest
(lib/production_recovery_shards.py). Pass the evidence directory of EVERY shard
(or one directory for an unsharded run): the receipt is only passed when all
shards are present, destroyed their guest, passed every mark they own, came from
the same commit (and `--expected-commit`, when given) and tested the same binary
and sources, and together own every required scenario. A shard's downloaded
artifact root (holding one issue24-production-* directory) is accepted too.
SHA-256 receipts detect corruption; they do not authenticate evidence producers.
"""
import argparse
import hashlib
import importlib.util
import ipaddress
import io
import json
import pathlib
import re
import subprocess
import tarfile

PACKET_CONTRACT = 'issue24-linux-packets-v5'
RECOVERY_CONTRACT = 'issue24-linux-packets-v4'
CONTRACT = PACKET_CONTRACT
# nftables-by-default spec, Seam 3: FORWARD recovery, forward-check, manager
# reload and readable iptables-legacy scenarios required since contract v4.
SEAM3_RECOVERY = set('''docker_forward_timeout_rollback docker_forward_timeout_rollback_nftables
docker_forward_timeout_rollback_iptables rollback_timeliness
docker_forward_cli_kill_rollback docker_forward_cli_kill_rollback_nftables
docker_forward_reboot_restore docker_forward_reboot_restore_nftables
docker_forward_container_churn docker_forward_container_churn_nftables
forward_check_detects_drift forward_check_detects_drift_nftables
forward_check_detects_drift_iptables ufw_reload_preserves_manyfw
firewalld_reload_preserves_manyfw legacy_readable_nonconflicting_apply'''.split())
# Issue #55: path-analysed allows next to Docker (published port), UFW, and
# firewalld.
ISSUE55_RECOVERY = set('''issue55_docker_published_allow_applies
issue55_docker_published_port_allow_refused issue55_foreign_drop_refuses_allow
issue55_ufw_permitted_allow_applies issue55_ufw_dropped_allow_refused
issue55_firewalld_permitted_allow_applies issue55_firewalld_dropped_allow_refused'''.split())
# Issue #65 stage 2: schema v2 FORWARD (a Docker-published allow under the v2
# forward default deny, container egress and container-to-container traffic
# unaffected; forward-chain rollback and reboot restore), in both Docker modes.
V2_FORWARD_RECOVERY = {f'v2_forward_default_{scenario}_{mode}'
                       for scenario in ('docker_allow', 'rollback', 'reboot_restore')
                       for mode in ('nftables', 'iptables')}
# Issue #65 stage 3: schema v2 OUTPUT (a deny of this host's own egress with
# its DNS-cut warning, other egress and SSH management unaffected; the output
# chain's timeout rollback restoring egress).
V2_OUTPUT_RECOVERY = {'v2_output_deny_with_warning', 'v2_output_timeout_rollback',
                      'v2_output_checkpoint_rollback'}
# Issue #65 stage 4: schema v2 NAT (refusal on collision with a Docker publish
# and a foreign nft dnat before any change; dnat, redirect, and masquerade in
# force; ManyFW's -110 mapping winning over a later -100 one; the nat
# chains' timeout and checkpoint rollbacks).
V2_NAT_RECOVERY = {'v2_nat_refuses_docker_publish_collision',
                   'v2_nat_refuses_foreign_dnat_collision', 'v2_nat_timeout_rollback',
                   'v2_nat_dnat_redirect_masquerade', 'v2_nat_first_mapping_wins',
                   'v2_nat_checkpoint_rollback'}
# Issue #65 stage 5 (chains-v11): schema v2 docker: sources (the owned set
# pair's timeout rollback; the right container allowed to a host service and
# a cidr: destination, another on the same network denied; recreation,
# readdressing, and address reuse followed by docker-sync; the pair expiring
# on its own when the Docker daemon stops, when the docker-sync service stops
# (SIGTERM), and when it is killed, measured against the lease sampled after
# the writer is gone; a healthy watcher keeping the container admitted
# without a gap for more than a minute; no delete anywhere; the pair
# declarations restored from a checkpoint; a sidecar of another identity that
# outlives its target stays in the allowed container's network namespace, so
# the address is withheld, found by the namespace inode alone).
V2_DOCKER_SOURCE_RECOVERY = {'v2_docker_source_timeout_rollback',
                             'v2_docker_source_allow_and_deny',
                             'v2_docker_source_recreate_readdress_reuse',
                             'v2_docker_source_daemon_stop_expires',
                             'v2_docker_source_service_stop_expires',
                             'v2_docker_source_service_kill_expires',
                             'v2_docker_source_healthy_watcher_continuous',
                             'v2_docker_source_never_deletes',
                             'v2_docker_source_namespace_chain_withheld',
                             'v2_docker_source_checkpoint_rollback'}
# Issue #65 stage 6: the product observes the host itself. `plan -f POLICY
# --observe` on a bare host plans INPUT, OUTPUT, NAT and the forward default
# on hooks it proved have no foreign base chain, and changes nothing;
# `apply -f POLICY` on that host is in force, confirmed, and a second Apply left
# unconfirmed rolls back; `apply -f POLICY --dry-run` is read-only; a
# `docker run -p` published service is allowed under the forward default next
# to an unlabelled publishing container the default closes, in both Docker
# modes. The shard's nft batch archive holds the check-only batches of the
# capability probe (CHECK-PROBE) and of the dry run's change (CHECK-OWNED).
OBSERVED_APPLY_RECOVERY = {'observed_plan_bare_host_hooks_absent',
                           'observed_apply_bare_host_confirm_and_rollback',
                           'observed_apply_docker_published_allow_iptables',
                           'observed_apply_docker_published_allow_nftables',
                           'observed_plan_dry_run_is_read_only'}
OBSERVED_APPLY_MARK = 'observed_plan_bare_host_hooks_absent'
CHECK_ONLY_TAGS = ('CHECK-PROBE ', 'CHECK-OWNED ')
RECOVERY = (SEAM3_RECOVERY | ISSUE55_RECOVERY | V2_FORWARD_RECOVERY
            | V2_OUTPUT_RECOVERY | V2_NAT_RECOVERY | V2_DOCKER_SOURCE_RECOVERY
            | OBSERVED_APPLY_RECOVERY) | set('''partial_apply ambiguous_apply_commit_recovered cli_kill_after_batch
cli_kill_before_commit_kills_submitter
ssh_loss_and_recovery successful_confirmation rollback_failure_and_retry
ambiguous_rollback_commit_retry corrupt_checkpoint_refusal_and_retry
supervisor_loss_and_restart recovery_arm_mismatch_fails_closed
recovery_arm_missing_fails_closed orphaned_arm_blocks_new_apply
corrupt_transaction_store_blocks_apply reboot_before_apply wrong_token_refused
expired_token_refused reboot_during_applying reboot_during_verifying
reboot_during_confirmation reboot_restores_nonempty_checkpoint
timeout_automatic_recovery wall_clock_rollback_monotonic_recovery reboot_pending_apply
concurrent_manyfw_transaction ipv4_real_loopback ipv6_real_loopback docker_iptables
docker_native_nftables ufw_coexistence firewalld_coexistence
concurrent_external_manager_divergence no_global_or_table_flush'''.split())


def packet_cases():
    names = set('''source-cidr-match source-cidr-mismatch port-range-low port-range-high
source-mismatch port-mismatch local-host-address-alias interface-match interface-mismatch
default-Allow default-Deny interface-timeout established-stream
outbound-return-default-deny loopback-default-deny
icmpv6-neighbor-discovery-default-deny routed-nat-preserved
output-only-backend-refusal forward-only-backend-refusal default-Reject
unresolved-source-refusal unknown-capability-refusal arbitrary-destination-cidr-refusal
routed-destination-cidr-forward-allow
opt-in-bypass-refusal non-systemd-refusal incompatible-foreign-input-refusal
nft-flowtable-offload-refusal iptables-legacy-active-refusal'''.split())
    names.update(f'iptables-nft-{f}-{v}' for f in ('v4', 'v6') for v in ('ACCEPT', 'DROP'))
    names.update(f'{p}-{a}' for p in ('Tcp', 'Udp', 'Icmp', 'Icmpv6') for a in ('Deny', 'Reject', 'Allow'))
    names.update(f'{p}-ipv6-{a}' for p in ('Tcp', 'Udp') for a in ('Deny', 'Reject', 'Allow'))
    names.update(f'composition-{n}-{a}' for n in (-400, 100) for a in ('accept', 'drop'))
    names.update(f'composition-{family}-{protocol}-{priority}-{verdict}'
                 for family, protocol in (('v6', 'Tcp'), ('v4', 'Udp'))
                 for priority in (-400, 100) for verdict in ('accept', 'drop'))
    names.update(f'{f}-{n}' for f in ('v4', 'v6') for n in (
        'host-address-match', 'host-address-mismatch', 'interface-only-match',
        'interface-only-mismatch', 'source-match', 'source-mismatch', 'default-Allow',
        'default-Deny', 'family-isolation', 'precedence-allow-first', 'precedence-deny-first'))
    names.update(f'{f}-{p}-{n}' for f in ('v4', 'v6') for p in ('Tcp', 'Udp')
                 for n in ('any-port-low', 'any-port-high', 'any-port-outside',
                           'range-low', 'range-high', 'range-outside'))
    return names


def diagnostic_of(stderr):
    """The structured diagnostic of a refused Apply: the LAST non-empty line of
    its stderr, one JSON object (human review lines may precede it; KVM run
    48438977300 broke on reading the whole of stderr as JSON)."""
    lines = [line for line in stderr.splitlines() if line.strip()]
    return json.loads(lines[-1])['diagnostic'] if lines else ''


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_default_deny_exceptions(document, submitted):
    entries = []
    for item in document.get('nftables', []):
        rule = item.get('add', {}).get('rule') if submitted else item.get('rule')
        if isinstance(rule, dict):
            entries.append((rule.get('comment', ''), rule.get('expr')))
    comments = [comment for comment, _ in entries]
    exception_names = (
        'manyfw-exception-v1-established-related',
        'manyfw-exception-v1-loopback',
        'manyfw-exception-v1-icmpv6-control',
        'manyfw-exception-v1-dhcpv6-client',
    )
    require(all(comments.count(name) == 1 for name in exception_names),
            'missing or duplicate default-deny exception rules')
    expected_types = {
        'nd-neighbor-solicit', 'nd-neighbor-advert',
        'nd-router-solicit', 'nd-router-advert',
    }

    def exact_set(value, values):
        return (isinstance(value, dict) and set(value) == {'set'} and
                isinstance(value.get('set'), list) and
                all(isinstance(item, str) for item in value['set']) and
                len(value['set']) == len(set(value['set'])) and set(value['set']) == values)

    def exact_match(expression):
        if not isinstance(expression, dict) or set(expression) != {'match'}:
            return None
        predicate = expression['match']
        if not isinstance(predicate, dict) or set(predicate) != {'left', 'op', 'right'}:
            return None
        return predicate

    def valid(comment, expression):
        if not isinstance(expression, list) or not expression or expression[-1] != {'accept': None}:
            return False
        predicates = expression[:-1]
        if comment == 'manyfw-exception-v1-established-related':
            if len(predicates) != 1:
                return False
            predicate = exact_match(predicates[0])
            if predicate is None:
                return False
            return (predicate.get('left') == {'ct': {'key': 'state'}} and
                    predicate.get('op') in ('in', '==') and
                    exact_set(predicate.get('right'), {'established', 'related'}))
        if comment == 'manyfw-exception-v1-loopback':
            if len(predicates) != 1:
                return False
            predicate = exact_match(predicates[0])
            if predicate is None:
                return False
            return (predicate.get('left') == {'meta': {'key': 'iifname'}} and
                    predicate.get('op') == '==' and predicate.get('right') == 'lo')
        if comment == 'manyfw-exception-v1-dhcpv6-client':
            # A DHCPv6 server's reply (udp 547 -> 546) from a link-local
            # address only (owner decision, 2026-12-09).
            if len(predicates) != 3:
                return False
            source, sport, dport = (exact_match(predicate) for predicate in predicates)
            if source is None or sport is None or dport is None:
                return False
            return (source.get('left') == {'payload': {'protocol': 'ip6', 'field': 'saddr'}} and
                    source.get('op') == '==' and
                    source.get('right') == {'prefix': {'addr': 'fe80::', 'len': 10}} and
                    sport.get('left') == {'payload': {'protocol': 'udp', 'field': 'sport'}} and
                    sport.get('op') == '==' and sport.get('right') == 547 and
                    dport.get('left') == {'payload': {'protocol': 'udp', 'field': 'dport'}} and
                    dport.get('op') == '==' and dport.get('right') == 546)
        if comment != 'manyfw-exception-v1-icmpv6-control':
            return False
        payload_type = {'payload': {'protocol': 'icmpv6', 'field': 'type'}}
        if len(predicates) == 2:
            protocol = exact_match(predicates[0])
            types = exact_match(predicates[1])
            if protocol is None or types is None:
                return False
            return (protocol.get('left') == {'meta': {'key': 'l4proto'}} and
                    protocol.get('op') == '==' and protocol.get('right') == 'ipv6-icmp' and
                    types.get('left') == payload_type and types.get('op') == 'in' and
                    exact_set(types.get('right'), expected_types))
        if len(predicates) == 1:
            predicate = exact_match(predicates[0])
            if predicate is None:
                return False
            return (predicate.get('left') == payload_type and predicate.get('op') == '==' and
                    exact_set(predicate.get('right'), expected_types))
        return False

    for comment, expression in entries:
        if comment in exception_names:
            require(valid(comment, expression),
                    'invalid default-deny exception expression: ' + comment)
        elif comment.startswith('manyfw-exception-v1-'):
            require(False, 'unexpected default-deny exception rule: ' + comment)
    positions = [comments.index(name) for name in exception_names]
    require(positions == sorted(positions),
            'default-deny exceptions are not in the emitted order')
    defaults = [(index, comment, expression)
                for index, (comment, expression) in enumerate(entries)
                if comment.startswith('manyfw-default-v1-')]
    require(len({comment for _, comment, _ in defaults}) == len(defaults),
            'duplicate managed default-deny rule')
    for _, _, expression in defaults:
        predicate = exact_match(expression[0]) if isinstance(expression, list) and expression else None
        require(
            isinstance(expression, list) and len(expression) == 2 and predicate is not None and
            predicate.get('op') == '==' and
            predicate.get('left') == {'meta': {'key': 'nfproto'}} and
            predicate.get('right') in ('ipv4', 'ipv6') and
            expression[1] == {'drop': None},
            'invalid managed default-deny expression',
        )
    require(defaults and max(positions) < min(index for index, _, _ in defaults),
            'default-deny exceptions are not ordered before family drops')


def ipv6_equal(address, expected):
    try:
        return ipaddress.IPv6Address(address) == ipaddress.IPv6Address(expected)
    except (ipaddress.AddressValueError, TypeError):
        return False


def pairs(rows):
    result = {}
    for key, value in rows:
        require(key not in result, 'duplicate entry: ' + key)
        result[key] = value
    return result


def sha(value):
    require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value), 'invalid SHA256')
    return value


def hashes(text):
    return pairs((name, sha(digest)) for digest, name in
                 (line.split('  ', 1) for line in text.splitlines()))


def production_path(name):
    return (name.startswith(('crates/', 'src/', '.cargo/')) or
            pathlib.PurePosixPath(name).name in ('Cargo.toml', 'Cargo.lock') or
            name in ('build.rs', 'rust-toolchain', 'rust-toolchain.toml'))


# The repository root: this file is tests/integration/kvm/evidence/<name>.
REPOSITORY_ROOT = pathlib.Path(__file__).resolve().parents[4]


def production_inventory(root):
    """Include every crate file, not just Rust: build scripts may read fixtures."""
    names = subprocess.check_output([
        'git', '-C', str(root), 'ls-files', '-z', '--cached', '--others',
        '--exclude-standard']).decode().split('\0')
    return {name for name in names if name and production_path(name)}


def safe_relative(name):
    path = pathlib.PurePosixPath(name)
    require(bool(name) and not path.is_absolute() and '..' not in path.parts and
            '\\' not in name and '\x00' not in name, 'unsafe evidence path: ' + name)
    return path


ROUTED_V2_CASE = 'routed-destination-cidr-forward-allow'
ROUTED_V2_OUTCOMES = {'allowed': 'allow', 'other-source': 'drop', 'other-protocol': 'drop',
                      'other-port': 'drop', 'input-still-open': 'allow'}


def expected_outcome(name):
    if name in {
        'outbound-return-default-deny',
        'loopback-default-deny',
        'icmpv6-neighbor-discovery-default-deny',
    }:
        return 'allow'
    if name.startswith('composition-'):
        return 'drop'
    if name.startswith('iptables-nft-'):
        # External ACCEPT composes with a ManyFW deny; external DROP must refuse
        # the ManyFW allow before mutation. Both packet outcomes remain drops.
        return 'drop'
    if name.endswith(('-Reject',)):
        return 'reject'
    if name.endswith(('-Allow', '-mismatch', '-family-isolation',
                      '-precedence-allow-first', '-range-outside')):
        return 'allow'
    return 'drop'


def archive_evidence(data, results):
    """Inspect in memory; never extract or follow archive links."""
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        for member in archive:
            path = safe_relative(member.name)
            if member.isdir():
                continue
            require(member.isfile(), 'non-regular archive member: ' + member.name)
            name = str(path)
            require(name not in files, 'duplicate archive member: ' + name)
            stream = archive.extractfile(member)
            require(stream is not None, 'unreadable archive member: ' + name)
            files[name] = stream.read()
            require(len(files[name]) == member.size, 'truncated archive member: ' + name)
    require(json.loads(files['evidence.json']) == results, 'archive evidence mismatch')
    cases = results['cases']
    require(isinstance(cases, dict), 'missing packet case evidence')
    rules = 0
    wire = 0
    for name, value in cases.items():
        if name.endswith('-nft'):
            require(isinstance(json.loads(value).get('nftables'), list), 'invalid effective rules: ' + name)
            rules += 1
        if name.endswith('-submitted-json'):
            path = str(safe_relative(value))
            require(isinstance(json.loads(files[path]).get('nftables'), list),
                    'invalid submitted nftables JSON: ' + name)
            rules += 1
        if name.endswith('-rulesets'):
            require(isinstance(value, dict) and bool(value), 'empty ruleset references')
            for reference in value.values():
                path = str(safe_relative(reference))
                require(isinstance(json.loads(files[path]).get('nftables'), list),
                        'invalid archived ruleset: ' + path)
                rules += 1
        packet = value.get('packet', value) if isinstance(value, dict) else None
        if isinstance(packet, dict) and 'wire_events' in packet:
            require(packet.get('outcome') in ('allow', 'drop', 'reject') and
                    isinstance(packet['wire_events'], list) and
                    all(isinstance(event, dict) for event in packet['wire_events']),
                    'invalid wire packet evidence: ' + name)
            wire += 1
    # Each ordinary case captures effective rules and its observed packet. Refusal,
    # timeout, NAT and established-stream cases have separate producer contracts.
    exception_cases = {
        'outbound-return-default-deny',
        'loopback-default-deny',
        'icmpv6-neighbor-discovery-default-deny',
    }
    ordinary = {name for name in packet_cases() if name not in {
        'interface-timeout', 'established-stream', 'routed-nat-preserved', 'default-Reject',
        ROUTED_V2_CASE}
        and name not in exception_cases
        and not (name.startswith('composition-') and name.endswith('-drop'))
        and not name.endswith('-refusal')}
    for name in ordinary:
        value = cases[name]
        require(isinstance(value, dict) and 'wire_events' in value,
                'missing case wire evidence: ' + name)
        require(value.get('outcome') == expected_outcome(name), 'case outcome mismatch: ' + name)
        if value['outcome'] == 'reject':
            ipv6 = 'ipv6' in name or name.startswith('Icmpv6')
            require(any(event.get('kind') == ('icmpv6-unreachable' if ipv6 else 'icmp-unreachable')
                        and event.get('icmp_type') == (1 if ipv6 else 3)
                        and event.get('icmp_code') == (4 if ipv6 else 3) for event in value['wire_events']),
                    'missing reject wire proof: ' + name)
        require(name + '-nft' in cases or name + '-rulesets' in cases,
                'missing case effective rules: ' + name)
        if name + '-rulesets' in cases:
            require('applied' in cases[name + '-rulesets'], 'missing applied ruleset: ' + name)
    # Schema v2 routed FORWARD allow (#65 stage 2): one wire-observed probe
    # per path, the allowed one admitted and the others dropped by the v2
    # forward default, with INPUT still open.
    routed = cases.get(ROUTED_V2_CASE)
    require(isinstance(routed, dict) and set(routed) == set(ROUTED_V2_OUTCOMES) and all(
        isinstance(routed[label], dict) and routed[label].get('outcome') == outcome and
        isinstance(routed[label].get('wire_events'), list)
        for label, outcome in ROUTED_V2_OUTCOMES.items()),
        'routed destination-CIDR forward allow evidence mismatch')
    require(ROUTED_V2_CASE + '-nft' in cases,
            'missing case effective rules: ' + ROUTED_V2_CASE)
    foreign_drop_refusals = {
        name for name in packet_cases()
        if name.startswith('composition-') and name.endswith('-drop')
    }
    for name in foreign_drop_refusals:
        value = cases[name]
        try:
            error = diagnostic_of(value.get('error', ''))
        except (json.JSONDecodeError, KeyError, TypeError):
            error = ''
        if error.startswith('backend: '):
            error = error.removeprefix('backend: ')
        require(
            value.get('stage') == 'apply' and value.get('returncode', 0) > 0 and
            value.get('before') == value.get('after') and
            value.get('outcome') == 'drop' and value.get('packet_before') == 'drop' and
            value.get('packet_after') == 'drop' and
            isinstance(value.get('observed_plan_applicability'), dict) and
            'Blocked' in value['observed_plan_applicability'] and
            value.get('observed_plan_diagnostic') == error and
            isinstance(value.get('observed_plan_fingerprint'), str) and
            bool(value['observed_plan_fingerprint']) and
            all(term in error for term in (
                'allow rule issue24-packet', 'table m24foreign', 'chain input',
                'hook Input', 'priority ', 'handle ', 'owner unknown',
                'resolve the foreign rule in its owning tool',
            )),
            'foreign-drop allow was not refused before mutation: ' + name,
        )
        after = value.get('after', {})
        require(
            not any(
                item.get('table', {}).get('family') == 'inet' and
                item.get('table', {}).get('name') == 'manyfw'
                for item in after.get('nftables', [])
            ),
            'foreign-drop refusal left a ManyFW table: ' + name,
        )
    legacy = cases['iptables-legacy-active-refusal']
    try:
        legacy_diagnostic = diagnostic_of(legacy.get('error', ''))
    except (json.JSONDecodeError, KeyError, TypeError):
        legacy_diagnostic = ''
    if legacy_diagnostic.startswith('backend: '):
        legacy_diagnostic = legacy_diagnostic.removeprefix('backend: ')
    def normalized_legacy_dump(value):
        return [
            line for line in value.splitlines()
            if not line.startswith('# Generated by ') and not line.startswith('# Completed on ')
        ]
    legacy_dump = legacy.get('legacy_dump', '')
    legacy_dump_after = legacy.get('legacy_dump_after', '')
    legacy_rule_lines = []
    current_table = None
    for line in normalized_legacy_dump(legacy_dump):
        if line.startswith('*'):
            current_table = line[1:]
            continue
        if line == 'COMMIT':
            current_table = None
            continue
        if current_table != 'filter':
            continue
        match = re.fullmatch(r'\[\d+:\d+\] (-A .+)', line)
        if match:
            legacy_rule_lines.append(match.group(1))
    require(
        legacy.get('stage') == 'apply' and legacy.get('returncode', 0) > 0 and
        legacy.get('before') == legacy.get('after') and
        'filter' in legacy.get('legacy_tables', '').splitlines() and
        '-A INPUT -p tcp -m tcp --dport 65434 -j DROP' in legacy_rule_lines and
        normalized_legacy_dump(legacy_dump_after) == normalized_legacy_dump(legacy_dump) and
        'table iptables-legacy/filter' in legacy_diagnostic and
        'allow rule issue24-packet conflicts' in legacy_diagnostic and
        'resolve the foreign rule in its owning tool' in legacy_diagnostic,
        'active iptables-legacy conflict was not refused before mutation',
    )
    for family in ('v4', 'v6'):
        name = f'iptables-nft-{family}-DROP'
        refusal = cases.get(name + '-refusal', {})
        try:
            diagnostic = diagnostic_of(refusal.get('error', ''))
        except (json.JSONDecodeError, KeyError, TypeError):
            diagnostic = ''
        require(
            refusal.get('stage') == 'apply' and refusal.get('returncode', 0) > 0 and
            refusal.get('before') == refusal.get('after') and
            refusal.get('iptables_before') == refusal.get('iptables_after') and
            'table filter chain INPUT hook Input' in diagnostic and
            'resolve the foreign rule in its owning tool' in diagnostic and
            name + '-nft' in cases and
            not any(
                item.get('table', {}).get('family') == 'inet' and
                item.get('table', {}).get('name') == 'manyfw'
                for item in refusal.get('after', {}).get('nftables', [])
            ),
            'iptables-nft foreign DROP was not refused without mutation: ' + name,
        )
    for name in ('outbound-return-default-deny', 'loopback-default-deny'):
        value = cases[name]
        exchange = value.get('exchange', {})
        require(value.get('outcome') == 'allow' and
                exchange.get('sent') == exchange.get('received') and
                isinstance(exchange.get('sent'), str) and bool(exchange['sent']),
                'missing successful payload round-trip: ' + name)
        references = cases.get(name + '-rulesets', {})
        require('applied' in references and 'restored' in references,
                'missing applied/restored ruleset evidence: ' + name)
        submitted_path = cases.get(name + '-submitted-json')
        require(isinstance(submitted_path, str),
                'missing exact submitted JSON artifact: ' + name)
        submitted = json.loads(files[str(safe_relative(submitted_path))])
        validate_default_deny_exceptions(submitted, submitted=True)
        applied = json.loads(files[str(safe_relative(references['applied']))])
        validate_default_deny_exceptions(applied, submitted=False)
    nd = cases['icmpv6-neighbor-discovery-default-deny']
    nd_events = nd.get('wire_events', [])
    solicit = any(
        event.get('kind') == 'icmpv6-neighbor-solicit' and
        ipv6_equal(event.get('source'), 'fd24:0::2') and
        ipv6_equal(event.get('target'), 'fd24:0::1') and
        ipv6_equal(event.get('destination'), 'ff02::1:ff00:1')
        for event in nd_events
    )
    advert = any(
        event.get('kind') == 'icmpv6-neighbor-advert' and
        ipv6_equal(event.get('source'), 'fd24:0::1') and
        ipv6_equal(event.get('target'), 'fd24:0::1') and
        ipv6_equal(event.get('destination'), 'fd24:0::2')
        for event in nd_events
    )
    require(
        nd.get('outcome') == 'allow' and nd.get('echo_outcome') == 'drop' and
        solicit and advert and
        nd.get('neighbor', {}).get('lladdr') and
        'FAILED' not in nd.get('neighbor', {}).get('state', []),
        'missing IPv6 neighbor-discovery packet proof',
    )
    nd_references = cases.get('icmpv6-neighbor-discovery-default-deny-rulesets', {})
    require('applied' in nd_references and 'restored' in nd_references,
            'missing applied/restored neighbor-discovery ruleset evidence')
    nd_submitted_path = cases.get('icmpv6-neighbor-discovery-default-deny-submitted-json')
    require(isinstance(nd_submitted_path, str),
            'missing exact submitted JSON for neighbor discovery')
    nd_submitted = json.loads(files[str(safe_relative(nd_submitted_path))])
    validate_default_deny_exceptions(nd_submitted, submitted=True)
    nd_applied = json.loads(files[str(safe_relative(nd_references['applied']))])
    validate_default_deny_exceptions(nd_applied, submitted=False)
    default_reject = cases['default-Reject']
    if default_reject.get('stage') == 'apply':
        error = default_reject.get('error', '').lower()
        require(default_reject.get('returncode', 0) > 0 and
                (('default' in error and 'reject' in error and
                  any(term in error for term in ('unsupported', 'not supported', 'not a valid'))) or
                 'unsupported typed operation' in error) and
                default_reject.get('before') == default_reject.get('after'),
                'default Reject refusal was not a pre-mutation refusal')
    else:
        require(default_reject.get('stage') == 'apply-and-packet-verification' and
                default_reject.get('before') == default_reject.get('after'),
                'default Reject lacks refusal or applied-state evidence')
        packet = default_reject.get('packet', {})
        require(packet.get('outcome') == 'reject' and any(
                    event.get('kind') == 'icmp-unreachable' and
                    event.get('icmp_type') == 3 and event.get('icmp_code') == 3
                    for event in packet.get('wire_events', [])),
                'default Reject lacks IPv4 reject packet proof')
    require(rules > 0 and wire > 0, 'missing effective rules or wire packets')


def shard_plan():
    """The production recovery shard plan the suite, the workflow and this gate share."""
    path = pathlib.Path(__file__).resolve().parents[1] / 'lib' / 'production_recovery_shards.py'
    spec = importlib.util.spec_from_file_location('production_recovery_shards', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def recovery_dir(root):
    """An evidence directory, or an artifact root holding exactly one
    `issue24-production-*` directory (what downloading a shard's artifact gives)."""
    root = pathlib.Path(root)
    require(not root.is_symlink(), 'symlink evidence directory: ' + str(root))
    if (root / 'issue24-release-gate.json').exists():
        return root
    runs = sorted(path for path in root.glob('issue24-production-*') if path.is_dir())
    require(len(runs) == 1, 'expected exactly one issue24-production-* run in ' + str(root))
    return runs[0]


class Evidence:
    """Reads evidence files and records the SHA-256 of every one it reads."""

    def __init__(self, receipt):
        self.receipt = receipt

    def read_bytes(self, root, name):
        require(not root.is_symlink(), 'symlink evidence directory: ' + str(root))
        relative = safe_relative(name)
        path = root
        for part in relative.parts:
            path = path / part
            require(not path.is_symlink(), 'symlink evidence: ' + str(path))
        data = path.read_bytes()
        self.receipt['evidence'].append({'path': str(path.resolve()),
                                         'sha256': hashlib.sha256(data).hexdigest()})
        return data

    def read(self, root, name):
        return self.read_bytes(root, name).decode('utf-8')

    def document(self, root, name):
        return json.loads(self.read(root, name), object_pairs_hook=lambda rows: pairs(rows))

    def manifest(self, root, expected_contract, inventory):
        value = self.document(root, 'source-manifest.json')
        require(value['contract_version'] == expected_contract,
                'source manifest contract mismatch: ' + str(root))
        sources = pairs((e['path'], e) for e in value['sources'])
        require({name for name in sources if production_path(name)} == inventory,
                'production manifest inventory mismatch')
        selected = {}
        for name in inventory:
            entry = sources[name]
            require(set(entry) == {'path', 'sha256'}, 'non-regular production source: ' + name)
            selected[name] = sha(entry['sha256'])
        require('Cargo.toml' in selected and 'Cargo.lock' in selected and
                any(n.endswith('.rs') for n in selected), 'incomplete production source manifest')
        return selected


def recovery_shards(evidence, roots, inventory, expected_commit=None):
    """Validate the production recovery evidence of every shard and require the
    union: each guest from the same commit and the same binary, destroyed, with
    every mark it owns Passed, and the shards together owning every required
    scenario exactly once. Returns (commit, binary, shard names, tailscale)."""
    plan = shard_plan()
    shards = {}
    for root in roots:
        gate = evidence.document(root, 'issue24-release-gate.json')
        # Evidence of an unsharded run (and of the runs before sharding) has
        # no `shard`: one guest that ran every stage.
        shard = gate.get('shard', plan.ALL)
        require(shard == plan.ALL or shard in plan.SHARDS, 'unknown recovery shard: ' + str(shard))
        require(shard not in shards, 'duplicate recovery shard evidence: ' + shard)
        shards[shard] = (root, gate)
    require(shards, 'no recovery evidence')
    if plan.ALL in shards:
        require(len(shards) == 1, 'unsharded recovery evidence cannot be mixed with shard evidence')
    else:
        missing = sorted(set(plan.SHARDS) - set(shards))
        require(not missing, 'missing recovery shard evidence: ' + ', '.join(missing))
    required = RECOVERY | set(plan.COMMON)
    covered = set()
    commits, binaries, manifests, tailscale = set(), set(), [], {}
    for shard, (root, gate) in sorted(shards.items()):
        require(gate['contract_version'] == RECOVERY_CONTRACT, 'gate contract mismatch')
        require(gate['teardown'] == 'destroyed', 'guest not destroyed: ' + str(root))
        require('Stopped and removed disposable guest state.' in evidence.read(root, 'vm-down.log'),
                'missing successful teardown log')
        require(gate['suite_type'] == 'production_recovery', 'wrong recovery suite')
        require(gate.get('recovery_eligible') is True and gate.get('release_eligible') is False,
                'recovery gate eligibility is inconsistent')
        tailscale = gate.get('compatibility_scenarios', {}).get('tailscale_interoperability', {})
        require(tailscale.get('status') == 'NotApplicable' and
                tailscale.get('deferred_contract') == 'docs/specs/issue-24-linux-enforcement.md',
                'separate Tailscale compatibility contract is not retained')
        owned = set(plan.scenarios(shard))
        reported = gate['critical_scenarios']
        statuses = pairs(line.split('\t', 1) for line in
                         evidence.read(root, 'status.tsv').splitlines() if line)
        # A sharded gate names every mark its guest owns, so every one of
        # them must have passed, as status.tsv and the gate both say; the
        # earlier whole-suite evidence is checked for the required marks.
        checked = owned if 'shard' in gate else required & owned
        for name in sorted(checked):
            require(statuses.get(name) == 'Passed' and reported.get(name) == 'Passed',
                    'recovery scenario not passed: ' + name)
        require(all(value == 'Passed' for value in reported.values()),
                'additional recovery critical scenario not passed')
        require(reported.get('harness_completion') == 'Passed', 'recovery incomplete')
        if 'shard' in gate:
            # A shard's gate reports exactly the marks the plan assigns to it.
            require(set(reported) == owned | {'harness_completion'},
                    'recovery shard reports marks other than its own: ' + shard)
        if OBSERVED_APPLY_MARK in owned:
            # The guest that observed the host archived both kinds of
            # check-only batch (the shim tags what it saw).
            batches = evidence.read(root, 'production-nft-batches.txt').splitlines()
            for tag in CHECK_ONLY_TAGS:
                require(any(line.startswith(tag) for line in batches),
                        'observed-apply evidence holds no ' + tag.strip() + ' nft batch')
        covered |= owned
        metadata = pairs(line.split('=', 1) for line in evidence.read(root, 'metadata.txt').splitlines())
        require(metadata.get('recovery_shard', plan.ALL) == shard,
                'recovery shard metadata disagrees with its gate: ' + shard)
        commits.add(metadata['candidate_commit'])
        binaries.add(sha(metadata['binary_sha256']))
        manifests.append(evidence.manifest(root, RECOVERY_CONTRACT, inventory))
        require(hashes(evidence.read(root, 'installed-binary.sha256')).get('/usr/bin/manyfw')
                == metadata['binary_sha256'], 'installed guest binary mismatch')
    require(required <= covered, 'recovery scenarios owned by no shard: ' +
            ', '.join(sorted(required - covered)))
    require(len(commits) == 1, 'recovery shards come from different commits: ' +
            ', '.join(sorted(commits)))
    commit = next(iter(commits))
    require(re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', commit), 'invalid recovery candidate commit')
    require(expected_commit is None or commit == expected_commit,
            'recovery evidence is not from the expected commit')
    require(len(binaries) == 1, 'recovery shards tested different binaries')
    require(all(manifest == manifests[0] for manifest in manifests),
            'recovery shards have different production source manifests')
    return commit, next(iter(binaries)), sorted(shards), manifests[0], tailscale


def aggregate(recovery, packet, expected_commit=None):
    """`recovery` is one evidence directory or a sequence of them (one per
    production recovery shard); the union of the shards is what is accepted."""
    # This tool verifies producer evidence only. The dedicated review and its
    # approval record are an independent acceptance gate, not caller-supplied
    # booleans in an evidence bundle.
    receipt = {'contract_version': CONTRACT, 'evidence_gates_passed': False,
               'generic_linux_accepted': False,
               'production_authorized': False, 'source_runtime_review': 'pending',
               'compatibility_scenarios': {}, 'evidence': [], 'blockers': []}
    evidence = Evidence(receipt)
    read, read_bytes, document = evidence.read, evidence.read_bytes, evidence.document
    roots = [recovery] if isinstance(recovery, pathlib.Path) else list(recovery)

    try:
        inventory = production_inventory(REPOSITORY_ROOT)
        pg = document(packet, 'gate.json')
        recovery_commit, binary, shard_names, recovery_manifest, tailscale = recovery_shards(
            evidence, roots, inventory, expected_commit)
        receipt['compatibility_scenarios'] = {'tailscale_interoperability': tailscale}
        receipt['recovery_shards'] = shard_names
        require(pg['contract_version'] == PACKET_CONTRACT, 'gate contract mismatch')
        require(pg['teardown'] == 'destroyed', 'guest not destroyed: ' + str(packet))
        require('Stopped and removed disposable guest state.' in read(packet, 'vm-down.log'),
                'missing successful teardown log')
        require(pg['suite'] == 'linux-input-packets', 'wrong packet suite')
        require(pg.get('packet_eligible') is True, 'packet producer not eligible')
        require(pg.get('release_eligible') is False,
                'packet suite cannot authorize production release')
        results = document(packet, 'evidence.json')
        require(pg['results'] == results, 'packet embedded evidence mismatch')
        require(results['contract_version'] == PACKET_CONTRACT and results['complete'] is True,
                'packet incomplete or wrong contract')
        limitations = results.get('limitations', {})
        require(limitations.get('packet_offload') ==
                'unsupported and not disabled or exhaustively observed by this suite' and
                limitations.get('unobservable_or_bypass_paths') ==
                'unknown/unsupported; no control claim' and
                limitations.get('other_hooks') == 'OUTPUT and FORWARD unsupported',
                'packet evidence omits unsupported/offload limitations')
        for key in ('expected_cases', 'passed_cases'):
            ledger = results[key]
            require(isinstance(ledger, list) and len(ledger) == len(set(ledger)) and
                    set(ledger) == packet_cases(), 'packet ledger mismatch: ' + key)
        require(results['missing_coverage'] == [], 'packet missing coverage')
        commit = read(packet, 'commit.txt').strip()
        require(re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', commit) and
                recovery_commit == commit, 'candidate HEAD mismatch')
        require(recovery_manifest == evidence.manifest(packet, PACKET_CONTRACT, inventory),
                'production source manifest mismatch')
        require(hashes(read(packet, 'installed-binary.sha256')).get('/usr/bin/manyfw') == binary,
                'installed guest binary mismatch')
        artifacts = hashes(read(packet, 'artifacts.sha256'))
        helpers = [v for n, v in artifacts.items() if n.endswith('/issue24-linux-packet-guest.py')]
        installed_helpers = hashes(read(packet, 'installed-binary.sha256'))
        require(len(helpers) == 1 and installed_helpers.get('/tmp/issue24-linux-packet-guest.py') == helpers[0],
                'installed packet helper mismatch')
        binaries = [v for n, v in artifacts.items() if not n.endswith('/issue24-linux-packet-guest.py')]
        require(binaries == [binary], 'packet built binary mismatch')
        sums = hashes(read(packet, 'SHA256SUMS'))
        require({'guest-artifacts.tar.gz', 'run.log', 'gate.json', 'evidence.json',
                 'vm-down.log', 'source-manifest.json', 'installed-binary.sha256',
                 'artifacts.sha256', 'commit.txt'} <= sums.keys(), 'missing mandatory checksummed artifacts')
        for name, expected in sums.items():
            require(name != 'SHA256SUMS', 'self-referential checksum manifest')
            data = read_bytes(packet, name)
            require(hashlib.sha256(data).hexdigest() == expected, 'packet checksum mismatch: ' + name)
        archive_evidence(read_bytes(packet, 'guest-artifacts.tar.gz'), results)
        for entry in receipt['evidence'][:]:
            path = pathlib.Path(entry['path'])
            if path.parent == packet.resolve() and path.name != 'SHA256SUMS':
                require(sums.get(path.name) == entry['sha256'], 'packet checksum mismatch: ' + path.name)
        receipt.update(evidence_gates_passed=True, candidate_commit=commit,
                       binary_sha256=binary)
        receipt['blockers'].append(
            'dedicated post-remediation source/runtime review and approval record required')
    except (OSError, ValueError, KeyError, TypeError, AttributeError,
            tarfile.TarError, EOFError, subprocess.SubprocessError) as error:
        receipt['blockers'].append(str(error))
    return receipt


def aggregate_recovery(roots, expected_commit=None):
    """The production recovery evidence alone: every shard present, passed, and
    from the same commit (CI's gate over the shard artifacts of one run)."""
    receipt = {'contract_version': RECOVERY_CONTRACT, 'recovery_evidence_gates_passed': False,
               'evidence': [], 'blockers': []}
    try:
        evidence = Evidence(receipt)
        inventory = production_inventory(REPOSITORY_ROOT)
        commit, binary, shards, _, _ = recovery_shards(
            evidence, [recovery_dir(root) for root in roots], inventory, expected_commit)
        receipt.update(recovery_evidence_gates_passed=True, candidate_commit=commit,
                       binary_sha256=binary, recovery_shards=shards)
    except (OSError, ValueError, KeyError, TypeError, AttributeError,
            subprocess.SubprocessError) as error:
        receipt['blockers'].append(str(error))
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--expected-commit',
                        help='require every recovery shard to come from this commit')
    parser.add_argument('--recovery-only', action='store_true',
                        help='validate only the production recovery shards; print the receipt')
    parser.add_argument('paths', type=pathlib.Path, nargs='+',
                        help='RECOVERY_DIR... PACKET_DIR OUTPUT_JSON (only RECOVERY_DIR... '
                             'with --recovery-only)')
    args = parser.parse_args()
    if args.recovery_only:
        result = aggregate_recovery(args.paths, args.expected_commit)
        print(json.dumps(result, indent=2))
        return 0 if result['recovery_evidence_gates_passed'] else 1
    if len(args.paths) < 3:
        parser.error('expected RECOVERY_DIR... PACKET_DIR OUTPUT_JSON')
    *recovery_dirs, packet_dir, output_json = args.paths
    output = output_json.resolve()
    try:
        recoveries = [recovery_dir(root) for root in recovery_dirs]
        for root in (*(root.resolve() for root in recoveries), packet_dir.resolve()):
            require(not output.is_relative_to(root), 'output must not overwrite input evidence')
    except ValueError as error:
        parser.error(str(error))
    result = aggregate(recoveries, packet_dir, args.expected_commit)
    output_json.write_text(json.dumps(result, indent=2) + '\n')
    return 0 if result['evidence_gates_passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
