#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Cisco IPv6 SHA256 diagnostic. Does not modify production authentication.

The unmodified receiver is expected to fail IPv6 interoperability on 0.5.34.
This lab deliberately keeps HMAC reconstruction separate from adjacency tests.
"""
import argparse
from collections import Counter
import ipaddress
import json
from pathlib import Path
import sys
import time

import yaml

BASE = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(BASE / 'common'))
from interop import Lab, CapturePrerequisiteError, command, require_packet_access, rib_prefixes, result, write_report
import capture
import sha256_ipv6_wire as wire

CASES = ('SHA-09-WIRE', 'SHA-09-ALT', 'SHA-09-INTEROP')
ROLES = ('oe', 'ce')


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def validate(spec, topology):
    require(spec.get('schema') == 'openeigrp-cisco-sha256-ipv6-diagnostic/v1', 'wrong schema')
    require(spec.get('name') == '2R-sha256-cisco-ipv6' and tuple(spec.get('objectives', [])) == CASES,
            'scenario/objectives mismatch')
    require(spec.get('asn') == 4473 and 15 <= spec.get('probe_seconds', 0) <= 40,
            'invalid autonomous system or dwell')
    require(spec.get('password') == 'LabSHA256Secret' and
            spec.get('wrong_password') == 'LabWrongSHA256Secret', 'unexpected lab credentials')
    require(spec.get('alternate_cisco_linklocal') == 'FE80::12:ABCD',
            'alternate link-local must be the lab address')
    require(topology.get('provider') == 'clab' and topology.get('name') == 'eigrp-sha6',
            'unexpected topology')
    require(set(topology.get('nodes', {})) == {'oe', 'csr'} and
            topology['nodes']['oe'].get('device') == 'frr' and
            topology['nodes']['csr'].get('device') == 'csr', 'unexpected nodes')
    require(len(topology.get('links', [])) == 1 and not topology.get('module'),
            'expected one plain native transit link')
    for role, node in (('oe', 'oe'), ('ce', 'csr')):
        require(topology['nodes'][node]['loopback.ipv6'] == spec['nodes'][role]['ipv6_route'],
                'loopback mismatch')
    require(ipaddress.ip_interface(topology['links'][0]['oe']['ipv6']).network ==
            ipaddress.ip_network('2001:db8:4473:1::/64'), 'transit mismatch')


def analyze(pcap, phases, secrets, sources):
    """Use raw captured EIGRP, not IOS CLI output, for digest claims."""
    entries = []
    for index, timestamp, net in wire.packets(pcap):
        family, src, dst, _, packet = net
        if family != 6:
            continue
        item = wire.examine(packet, src, dst, timestamp, index, secrets['correct'])
        item['family'] = 6
        if item['auth'] and item['auth'].get('sha256_shape'):
            item['auth']['secret_matches'] = {
                label: wire.examine(packet, src, dst, timestamp, index, secret)['auth']['matches']
                for label, secret in secrets.items()}
        entries.append(item)
    phase_data = {}
    for label, window in phases.items():
        items = [p for p in entries if window['settled'] <= p['timestamp'] < window['end']]
        all_items = [p for p in entries if window['begin'] <= p['timestamp'] < window['end']]
        by_role = {}
        srcs = sources.get(label, {})
        for role in ROLES:
            source = srcs.get(role)
            selected = [p for p in items if p['source'] == source and
                        p['opcode'] == 'HELLO' and p['ack'] == 0 and
                        p['auth'] and p['auth'].get('sha256_shape')]
            matches = Counter((secret, profile) for p in selected
                              for secret, profiles in p['auth']['secret_matches'].items()
                              for profile in profiles)
            by_role[role] = {
                'source': source, 'hellos': len(selected),
                'key_ids': dict(Counter(str(p['auth']['key_id']) for p in selected)),
                'sequences': dict(Counter(str(p['auth']['auth_sequence']) for p in selected)),
                'checksum_valid': sum(p['checksum_ok'] for p in selected),
                'matches': [{'secret': secret, 'profile': profile, 'count': count}
                            for (secret, profile), count in sorted(matches.items())],
                'tlvs': [{'record': p['pcap_record'], 'hex': p['auth']['tlv_hex']}
                         for p in selected],
                'updates': sum(p['source'] == source and p['opcode'] == 'UPDATE'
                               and p['auth'] and p['auth'].get('sha256_shape')
                               for p in all_items),
                'init_updates': sum(p['source'] == source and p['opcode'] == 'UPDATE'
                                    and p['flags'] & 1 and p['auth'] and
                                    p['auth'].get('sha256_shape') for p in all_items),
                'route_updates': sum(p['source'] == source and p['opcode'] == 'UPDATE'
                                     and p['auth'] and p['auth'].get('sha256_shape') and
                                     any(t['type'] != 2 for t in p['tlvs']) for p in all_items),
                'rtp_acks': sum(p['source'] == source and p['opcode'] == 'HELLO'
                                and p['ack'] != 0 for p in all_items),
            }
        phase_data[label] = by_role
    return {'schema': 'openeigrp-sha256-ipv6-wire/v1', 'pcap': str(pcap),
            'sources': sources, 'phases': phase_data,
            'note': 'Independent packet analysis. A digest match does not prove adjacency.'}


def match(profile, secret, name):
    return any(v['secret'] == secret and v['profile'] == name and
               v['count'] == profile['hellos'] for v in profile['matches'])


def assess(report, analysis, *, alternate_applied, states):
    ph = analysis['phases']
    base = ph.get('matching')
    if base and all(base[r]['hellos'] >= 2 and base[r]['checksum_valid'] == base[r]['hellos']
                    for r in ROLES):
        ce, oe = base['ce'], base['oe']
        cisco_upper = match(ce, 'correct', 'open-text-uppercase-ipv6/zero-checksum/full')
        oe_lower = match(oe, 'correct', 'open-text/zero-checksum/full')
        oe_upper = match(oe, 'correct', 'open-text-uppercase-ipv6/zero-checksum/full')
        verified = (cisco_upper and (oe_lower or oe_upper) and
                    not match(ce, 'correct', 'open-text/zero-checksum/full'))
        finding = ('CISCO_UPPERCASE_OE_UPPERCASE' if oe_upper else
                   'CISCO_UPPERCASE_OE_LOWERCASE') if verified else 'SOURCE_FORMAT_UNVERIFIED'
        report['objectives']['SHA-09-WIRE'] = result('PASS' if verified else 'FAIL',
            finding=finding, evidence=base)
    else:
        report['objectives']['SHA-09-WIRE'] = result('FAIL', finding='INSUFFICIENT_AUTH_PACKETS',
            evidence=base)
    alt = ph.get('alternate', {}).get('ce', {})
    if not alternate_applied:
        report['objectives']['SHA-09-ALT'] = result('BLOCKED',
            finding='ALTERNATE_LINKLOCAL_NOT_CONFIGURED', evidence=alt)
    else:
        expected = 'fe80::12:abcd'
        valid = (alt.get('source') == expected and alt.get('hellos', 0) >= 2 and
                 alt['checksum_valid'] == alt['hellos'] and
                 match(alt, 'correct', 'open-text-uppercase-ipv6/zero-checksum/full'))
        report['objectives']['SHA-09-ALT'] = result('PASS' if valid else 'FAIL',
            finding='SECOND_ADDRESS_UPPERCASE_VERIFIED' if valid else 'SECOND_ADDRESS_UNVERIFIED',
            evidence=alt)
    initial = states.get('matching', {})
    mismatch = states.get('mismatch', {})
    restored = states.get('restored', {})
    usable = initial.get('peers') and initial.get('routes')
    recovered = restored.get('peers') and restored.get('routes')
    rejected = mismatch.get('peers') is False and mismatch.get('routes') is False
    data = ph.get('matching', {})
    exchanged = all(data.get(role, {}).get('init_updates', 0) > 0 and
                    data.get(role, {}).get('route_updates', 0) > 0 and
                    data.get(role, {}).get('rtp_acks', 0) > 0 for role in ROLES)
    wrong = ph.get('mismatch', {}).get('ce', {})
    restored_wire = ph.get('restored', {}).get('ce', {})
    passwords_checked = (wrong.get('hellos', 0) >= 2 and
                         match(wrong, 'wrong', 'open-text-uppercase-ipv6/zero-checksum/full') and
                         restored_wire.get('hellos', 0) >= 2 and
                         match(restored_wire, 'correct',
                               'open-text-uppercase-ipv6/zero-checksum/full'))
    if usable and recovered and rejected and exchanged and passwords_checked:
        status, finding = 'PASS', 'ADJACENCY_RTP_ROUTES_WITHDRAW_RECOVER'
    elif not usable:
        status, finding = 'BLOCKED', 'INITIAL_IPV6_ADJACENCY_OR_ROUTES_ABSENT'
    else:
        status, finding = 'FAIL', 'IPV6_RTP_RECOVERY_OR_WITHDRAWAL_FAILED'
    report['objectives']['SHA-09-INTEROP'] = result(status, finding=finding,
                                                  states=states, rtp_exchanged=exchanged,
                                                  passwords_checked=passwords_checked)
    return report


class IPv6Lab(Lab):
    def _wait_ce(self, seconds):
        """Wait for the IPv6 transit configuration, not EIGRP authentication.

        This scenario intentionally enables EIGRP after starting its PCAP.
        The shared Lab readiness gate requires both EIGRP AFs to be present
        and would otherwise time out before packet capture begins.
        """
        def ready(config):
            text = config.lower()
            interface = text.partition('interface gigabitethernet2\n')[2].split('\n!', 1)[0]
            return ('ipv6 unicast-routing' in text and
                    'ipv6 address 2001:db8:4473:1::2/64' in interface)

        self.wait(lambda: self.ce_cli('show running-config'), ready, seconds)

    def configure(self, password):
        self.ce_config(['ipv6 unicast-routing', 'router eigrp SHA256TEST',
                        'address-family ipv6 unicast autonomous-system 4473',
                        'eigrp router-id 10.255.0.2',
                        'af-interface GigabitEthernet2',
                        f'authentication mode hmac-sha-256 0 {password}',
                        'no passive-interface', 'no shutdown', 'exit-af-interface',
                        'af-interface Loopback0', 'passive-interface', 'no shutdown',
                        'exit-af-interface', 'no shutdown'])
        self.oe_config(['router eigrp OpenEIGRP',
                        'address-family ipv6 unicast autonomous-system 4473',
                        'eigrp router-id 10.255.0.1', 'af-interface eth1',
                        'authentication mode hmac-sha-256 0 LabSHA256Secret',
                        'no passive-interface', 'no shutdown', 'exit-af-interface',
                        'af-interface lo', 'passive-interface', 'no shutdown',
                        'exit-af-interface', 'no shutdown'])

    def cisco_password(self, password):
        self.ce_config(['router eigrp SHA256TEST',
                        'address-family ipv6 unicast autonomous-system 4473',
                        'af-interface GigabitEthernet2',
                        f'authentication mode hmac-sha-256 0 {password}'])

    def alternate(self, address):
        self.ce_config(['interface GigabitEthernet2',
                        f'ipv6 address {address} link-local'])
        text = self.ce_cli('show ipv6 interface GigabitEthernet2')
        self.save('alternate-cisco-interface.log', text)
        return ipaddress.ip_address(address) == ipaddress.ip_address(self.peer_address('oe', 'ipv6'))

    def snapshot(self, phase):
        for role in ROLES:
            for kind, cmd in (
                ('neighbors', 'show eigrp address-family ipv6 4473 neighbors' if role == 'oe'
                 else 'show ipv6 eigrp neighbors'),
                ('rib', 'show ipv6 route' if role == 'oe' else 'show ipv6 route eigrp'),
                ('topology', 'show eigrp address-family ipv6 topology 4473' if role == 'oe'
                 else 'show ipv6 eigrp topology'),
                ('logging', 'show logging'), ('config', 'show running-config')):
                try:
                    data = self.oe_cli(cmd) if role == 'oe' else self.ce_cli(cmd)
                except Exception as exc:
                    data = 'CLI failed: ' + str(exc)
                self.save(f'{phase}-{role}-{kind}.log', data)

    def state(self):
        try:
            peers = all(self.has_peer(role, 'ipv6') for role in ROLES)
            routes = all(ipaddress.ip_network(self.info['nodes'][
                'csr' if role == 'oe' else 'oe']['loopback.ipv6']) in
                rib_prefixes(self.routes(role, 'ipv6'), role, 'ipv6', 'internal')
                for role in ROLES)
            return {'peers': peers, 'routes': routes}
        except Exception as exc:
            return {'peers': None, 'routes': None, 'error': str(exc)}


def execute(lab, spec, report):
    phases, sources, states = {}, {}, {}
    pcap = lab.artifacts / 'cisco-sha256-ipv6.pcap'
    marker = lab.artifacts / 'cisco-sha256-ipv6.capture.json'
    captured = False
    alternate_applied = False
    try:
        report['image'] = lab.deploy()
        version = lab.ce_cli('show version')
        require('17.03.06' in version, 'CSR IOS XE release differs from reference')
        lab.save('cisco-version-before-auth.log', version)
        lab.snapshot('before-auth')
        capture.start('eth1', pcap, marker, container=lab.oe)
        captured = True
        def phase(name, action):
            phases[name] = {'begin': time.time()}
            action()
            # Record exact observed link-local addresses after reconfiguration.
            sources[name] = {'ce': lab.peer_address('oe', 'ipv6'),
                             'oe': lab.peer_address('ce', 'ipv6')}
            phases[name]['settled'] = time.time()
            time.sleep(spec['probe_seconds'])
            expected = name != 'mismatch'
            if name in ('matching', 'mismatch', 'restored'):
                try:
                    lab.wait(lambda: lab.state(),
                             lambda state: state.get('peers') is expected and
                             state.get('routes') is expected,
                             50 if expected else 30, interval=4)
                except AssertionError:
                    pass
            states[name] = lab.state()
            phases[name]['end'] = time.time()
            lab.snapshot(name)

        phase('matching', lambda: lab.configure(spec['password']))
        try:
            phase('alternate', lambda: lab.alternate(spec['alternate_cisco_linklocal']))
            alternate_applied = (sources['alternate']['ce'] ==
                                 str(ipaddress.ip_address(spec['alternate_cisco_linklocal'])))
        except Exception as exc:
            lab.save('alternate-error.log', str(exc) + '\n')
            # Keep the evidence window if IOS rejected the requested address.
            phases.pop('alternate', None)
        phase('mismatch', lambda: lab.cisco_password(spec['wrong_password']))
        phase('restored', lambda: lab.cisco_password(spec['password']))
    except Exception as exc:
        report['error'] = str(exc)
    finally:
        report['windows'] = phases
        report['states'] = states
        report['alternate_applied'] = alternate_applied
        if captured:
            try:
                capture.stop(marker, require_packets=True)
                analysis = analyze(pcap, phases,
                                   {'correct': spec['password'], 'wrong': spec['wrong_password']},
                                   sources)
                lab.save('sha256-ipv6-wire.json', json.dumps(analysis, indent=2) + '\n')
                assess(report, analysis, alternate_applied=alternate_applied, states=states)
            except Exception as exc:
                report['capture_error'] = str(exc)
        for role, node in (('oe', lab.oe), ('ce', lab.ce)):
            try:
                lab.save(f'{role}-container.log', command(['docker', 'logs', node],
                        timeout=30, check=False))
            except Exception as exc:
                lab.save(f'{role}-container.log', str(exc))
    for case in CASES:
        report['objectives'].setdefault(case, result('BLOCKED',
            reason=report.get('capture_error') or report.get('error') or 'phase missing'))
    report['status'] = 'PASS' if all(report['objectives'][c]['status'] == 'PASS'
                                   for c in CASES) else 'FAIL'
    return report['status'] == 'PASS'


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--scenario', type=Path, required=True)
    parser.add_argument('--topology', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    args = parser.parse_args(argv)
    args.artifacts.mkdir(parents=True, exist_ok=True)
    report = {'scenario': '2R-sha256-cisco-ipv6', 'baseline': 'security-audit',
              'test_release': 'CSR1000v 17.03.06', 'objectives': {}, 'status': 'NOT_RUN'}
    try:
        spec = yaml.safe_load(args.scenario.read_text())
        validate(spec, yaml.safe_load(args.topology.read_text()))
        require_packet_access()
        passed = execute(IPv6Lab(args.topology, args.artifacts), spec, report)
    except Exception as exc:
        report['error'] = str(exc)
        passed = False
    for case in CASES:
        report['objectives'].setdefault(case, result('BLOCKED', reason=report.get('error', 'not run')))
    report['status'] = 'PASS' if passed else 'FAIL'
    report['required'] = CASES
    write_report(args.artifacts, report)
    for case in CASES:
        item = report['objectives'][case]
        print(item['status'], case, item.get('finding', ''), flush=True)
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
