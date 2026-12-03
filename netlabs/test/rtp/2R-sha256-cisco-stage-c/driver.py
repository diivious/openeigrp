#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Diagnostic-only CSR1000v SHA256 keychain and IPv6 wire investigation.

Capture precedes auth. Findings require original Cisco packet evidence and
retained IOS configuration; rejected CLI is evidence, not a harness crash.
No production keychain semantics are assumed or changed.
"""
import argparse
from collections import Counter
import ipaddress
import json
from pathlib import Path
import re
import sys
import time

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'common'))
from interop import (Lab, CapturePrerequisiteError, command, require_packet_access,
                     rib_prefixes, result, write_report)
import capture
import sha256_stage_c_wire as sha256_wire

CASES = ('SHA-05', 'SHA-06', 'SHA-07', 'SHA-08', 'SHA-09')
ROLES = ('oe', 'ce')
CHAIN = 'OE05SHA'
CISCO_VERSION = '17.03.06'


def require(ok, reason):
    if not ok:
        raise AssertionError(reason)


def validate(spec, topology):
    require(spec.get('schema') == 'openeigrp-cisco-sha256-stage-c/v1' and
            spec.get('name') == '2R-sha256-cisco-stage-c' and
            tuple(spec.get('objectives', [])) == CASES, 'Stage C schema/objectives mismatch')
    require(spec.get('asn') == 4473 and spec.get('families') == ['ipv4', 'ipv6'],
            'unsupported address family/AS')
    require(spec.get('password') == 'LabSHA256Secret' and
            spec.get('keychain') == CHAIN and
            spec.get('keys') == {17: 'LabSHA256Key17', 18: 'LabSHA256Key18'},
            'unexpected laboratory password or keychain')
    require(15 <= spec.get('probe_seconds', 0) <= 40, 'invalid capture dwell')
    require(tuple(spec.get('nodes', {})) == ROLES, 'incorrect router roles')
    require(topology.get('provider') == 'clab' and topology.get('name') == 'eigrp-shac',
            'unexpected topology')
    require(re.fullmatch(r'eigrp-[a-z0-9-]{1,10}', topology['name']) is not None,
            'unsupported topology name')
    nodes = topology.get('nodes', {})
    require(set(nodes) == {'oe', 'csr'} and nodes['oe'].get('device') == 'frr' and
            nodes['csr'].get('device') == 'csr' and not topology.get('module') and
            not any(n.get('config') for n in nodes.values()),
            'native underlay only: EIGRP must be disabled before capture')
    require(len(topology.get('links', [])) == 1, 'one transit link expected')
    for role, node in (('oe', 'oe'), ('ce', 'csr')):
        item = spec['nodes'][role]
        require(topology['links'][0][node]['ipv4'] == item['ipv4'] + '/30',
                'transit IPv4 mismatch')
        require(ipaddress.ip_network(item['ipv6_route']).prefixlen == 128,
                'expected dedicated IPv6 /128 loopback route')
        require(topology['nodes'][node]['loopback.ipv6'] == item['ipv6_route'],
                'IPv6 loopback mismatch')
        require(ipaddress.ip_interface(topology['links'][0][node]['ipv6']).network ==
                ipaddress.ip_network('2001:db8:4473:1::/64'),
                'unexpected IPv6 transit network')


def observed_profile(events):
    """Classify *observed* Cisco packets, never infer support from CLI alone."""
    traffic = [p for p in events if p['opcode'] in ('HELLO', 'UPDATE', 'QUERY', 'REPLY') and
               (p['opcode'] != 'HELLO' or p['ack'] == 0)]
    auth = [p['auth'] for p in traffic if p.get('auth') is not None]
    sha = [a for a in auth if a.get('sha256_shape')]
    matches = Counter((name, hypothesis) for a in sha for name, values in
                      a.get('candidate_matches', {}).items() for hypothesis in values)
    return {
        'packets': len(traffic), 'auth_tlvs': len(auth),
        'auth_types': dict(Counter(str(a.get('auth_type')) for a in auth)),
        'tlv_lengths': dict(Counter(str(a['tlv_length']) for a in auth)),
        'key_ids': dict(Counter(str(a.get('key_id')) for a in auth)),
        'auth_sequences': dict(Counter(str(a.get('auth_sequence')) for a in auth)),
        'hmac_matches': [dict(secret=name, profile=hyp, count=count)
                         for (name, hyp), count in sorted(matches.items())],
        'packets_with_sha256': len(sha),
        'packets_with_valid_checksum': sum(p['checksum_ok'] for p in traffic),
        'raw_auth_tlvs': [{'pcap_record': p['pcap_record'], 'timestamp': p['timestamp'],
                           'opcode': p['opcode'], 'tlv_hex': p['auth']['tlv_hex'],
                           'auth_type': p['auth'].get('auth_type'),
                           'key_id': p['auth'].get('key_id'),
                           'sequence': p['auth'].get('auth_sequence'),
                           'matches': p['auth'].get('candidate_matches', {})}
                          for p in traffic if p.get('auth') is not None],
    }


def analyze(pcap, phases, spec, ipv6_source=None, oe_ipv6_source=None):
    """Independently evaluate every known disposable secret in each phase."""
    candidates = {'direct': spec['password'],
                  'key17': spec['keys'][17], 'key18': spec['keys'][18]}
    records = []
    oe_ipv6 = []
    for index, timestamp, net in sha256_wire.packets(pcap):
        family, source, dest, _, packet = net
        if family == 6 and oe_ipv6_source and source == oe_ipv6_source:
            item = sha256_wire.examine(packet, source, dest, timestamp, index,
                                       spec['password'])
            if item['auth'] and item['auth'].get('sha256_shape'):
                item['auth']['candidate_matches'] = {'direct': item['auth']['matches']}
            oe_ipv6.append(item)
            continue
        if (family == 4 and source != spec['nodes']['ce']['ipv4']) or \
           (family == 6 and source != ipv6_source):
            continue
        item = sha256_wire.examine(packet, source, dest, timestamp, index,
                                   spec['password'])
        item['family'] = family
        if item['auth'] and item['auth'].get('sha256_shape'):
            item['auth']['candidate_matches'] = {
                label: sha256_wire.examine(packet, source, dest, timestamp, index,
                                          secret)['auth']['matches']
                for label, secret in candidates.items()}
        records.append(item)
    phase_result = {}
    for label, window in phases.items():
        if not isinstance(window, dict) or 'settled' not in window or 'end' not in window:
            continue
        family = 6 if label == 'sha09' else 4
        part = [p for p in records if p['family'] == family and
                window['settled'] <= p['timestamp'] < window['end']]
        phase_result[label] = observed_profile(part)
    ipv6_window = phases.get('sha09', {})
    oe_profile = observed_profile([p for p in oe_ipv6 if
        ipv6_window.get('settled', float('inf')) <= p['timestamp'] <
        ipv6_window.get('end', float('-inf'))])
    return {'schema': 'openeigrp-sha256-stage-c-wire/v1',
            'pcap': str(pcap), 'cisco_ipv6_source': ipv6_source,
            'openeigrp_ipv6_source': oe_ipv6_source,
            'openeigrp_ipv6_wire': oe_profile,
            'phases': phase_result, 'packets': records,
            'note': ('A reproduced digest proves only a candidate secret and HMAC input '
                     'for the captured packet. CLI acceptance alone proves no wire profile. '
                     'No SHA256 keychain send/accept semantics are presumed.')}


def classify_keychain(profile, *, direct_retained, keychain_retained):
    if profile['packets'] < 2:
        return 'INCONCLUSIVE_NO_TRAFFIC'
    if not keychain_retained:
        return 'KEYCHAIN_NOT_RETAINED'
    matches = {(m['secret'], m['profile']) for m in profile['hmac_matches']}
    sha = profile['packets_with_sha256']
    if sha:
        if sha != profile['auth_tlvs'] or sha < 2:
            return 'INCONCLUSIVE_MIXED_AUTH'
        names = {n for n, _ in matches}
        if 'direct' in names and not names.intersection({'key17', 'key18'}):
            return 'DIRECT_PASSWORD_WIRE' if direct_retained else 'INCONCLUSIVE_DIRECT_REMAINS_ACTIVE'
        if names.intersection({'key17', 'key18'}):
            return 'SHA256_KEYCHAIN_KEY_CANDIDATE'
        return 'SHA256_UNEXPLAINED_DIGEST'
    if profile['auth_types'].get('2'):
        return 'MD5_KEYCHAIN_WIRE'
    if not profile['auth_tlvs']:
        return 'NO_AUTH_TLV'
    return 'NON_SHA256_AUTH_WIRE'


class StageCLab(Lab):
    def __init__(self, topology, artifacts, spec):
        super().__init__(topology, artifacts)
        self.spec = spec
        self.attempts = {}

    def _wait_ce(self, seconds):
        address = re.escape(self.spec['nodes']['ce']['ipv4'])
        return self.wait(lambda: self.ce_cli('show ip interface brief'),
                         lambda out: any(re.search(
                             r'^GigabitEthernet2\s+' + address + r'\s+.*\bup\s+up\s*$',
                             line.strip()) for line in out.splitlines()), seconds)

    def try_ce(self, label, lines):
        try:
            self.ce_config(lines)
            accepted, error = True, None
        except Exception as exc:
            accepted, error = False, str(exc)
        self.attempts[label] = {'accepted_by_cli': accepted, 'error': error, 'commands': lines}
        self.save('cisco-config-attempts.json', json.dumps(self.attempts, indent=2) + '\n')
        return accepted

    def config(self, label):
        for role in ROLES:
            try:
                text = self.oe_cli('show running-config') if role == 'oe' else \
                       self.ce_cli('show running-config')
            except Exception as exc:
                text = f'CLI unavailable: {exc}\n'
            self.save(f'{label}-{role}-config.log', text)
        return self.ce_cli('show running-config')

    def snapshot(self, label, family='ipv4'):
        for role in ROLES:
            queries = (
                ('neighbors', f'show eigrp address-family {family} 4473 neighbors'
                 if role == 'oe' else
                 f'show {"ip" if family == "ipv4" else "ipv6"} eigrp neighbors'),
                ('rib', 'show ip route eigrp' if family == 'ipv4' else
                 'show ipv6 route' if role == 'oe' else 'show ipv6 route eigrp'),
                ('topology', f'show eigrp address-family {family} topology 4473'
                 if role == 'oe' else
                 f'show {"ip" if family == "ipv4" else "ipv6"} eigrp topology'),
                ('logging', 'show logging'), ('config', 'show running-config'))
            for kind, cmd in queries:
                try:
                    out = self.oe_cli(cmd) if role == 'oe' else self.ce_cli(cmd)
                except Exception as exc:
                    out = f'CLI unavailable: {exc}\n'
                self.save(f'{label}-{role}-{family}-{kind}.log', out)

    def direct_ipv4(self):
        password = self.spec['password']
        self.oe_config(['router eigrp OpenEIGRP',
                        'address-family ipv4 unicast autonomous-system 4473',
                        'eigrp router-id 10.255.0.1',
                        'network 10.44.53.1 0.0.0.0',
                        'network 10.255.0.1 0.0.0.0',
                        'af-interface eth1',
                        f'authentication mode hmac-sha-256 0 {password}',
                        'no passive-interface', 'no shutdown',
                        'exit-af-interface', 'no shutdown'])
        self.ce_config(['router eigrp SHA256TEST',
                        'address-family ipv4 unicast autonomous-system 4473',
                        'eigrp router-id 10.255.0.2',
                        'network 10.44.53.2 0.0.0.0',
                        'network 10.255.0.2 0.0.0.0',
                        'af-interface GigabitEthernet2',
                        f'authentication mode hmac-sha-256 0 {password}',
                        'no passive-interface', 'no shutdown',
                        'exit-af-interface', 'no shutdown'])
        require('authentication mode hmac-sha-256 ' in self.config('baseline'),
                'Cisco baseline SHA256 password not retained')
        self.peers('ipv4', True, 120)
        self.wait(lambda: {role: rib_prefixes(self.routes(role, 'ipv4'), role,
                                             'ipv4', 'internal') for role in ROLES},
                  lambda routes: all(ipaddress.ip_network(self.spec['nodes'][
                      'ce' if role == 'oe' else 'oe']['router_id'] + '/32') in routes[role]
                                     for role in ROLES), 120)

    def phase(self, phases, name, action=None, family='ipv4'):
        phases[name] = {'begin': time.time()}
        if action is not None:
            action()
        phases[name]['settled'] = time.time()
        time.sleep(self.spec['probe_seconds'])
        phases[name]['end'] = time.time()
        self.snapshot(name, family)

    def attach_chain(self):
        name, secret = self.spec['keychain'], self.spec['keys'][17]
        self.try_ce('sha05-keychain-create', [f'key chain {name}',
                    'key 17', f'key-string {secret}'])
        self.try_ce('sha05-keychain-attach', ['router eigrp SHA256TEST',
                    'address-family ipv4 unicast autonomous-system 4473',
                    'af-interface GigabitEthernet2',
                    f'authentication key-chain {name}'])
        self.config('sha05-after-config')

    def remove_direct(self):
        path = ['router eigrp SHA256TEST',
                'address-family ipv4 unicast autonomous-system 4473',
                'af-interface GigabitEthernet2']
        accepted = self.try_ce('sha06-remove-direct', path + [
            f'no authentication mode hmac-sha-256 0 {self.spec["password"]}'])
        if not accepted:
            self.try_ce('sha06-remove-direct-short', path + [
                'no authentication mode hmac-sha-256'])
        self.config('sha06-after-config')

    def rollover(self):
        # SHA-06 deliberately disabled SHA256 mode. Restore it before testing
        # key lifetimes; a keychain alone sent unauthenticated Hellos on IOS.
        self.try_ce('sha07-restore-sha256-mode', [
            'router eigrp SHA256TEST',
            'address-family ipv4 unicast autonomous-system 4473',
            'af-interface GigabitEthernet2',
            f'authentication mode hmac-sha-256 0 {self.spec["password"]}'])
        # Config-driven selection changes are observable even when IOS offers
        # no scheduled SHA256 rollover. Do not claim timer-driven rollover.
        self.try_ce('sha07-add-key18', ['key chain ' + CHAIN,
                    'key 18', f'key-string {self.spec["keys"][18]}'])
        self.try_ce('sha07-lifetime-key17', ['key chain ' + CHAIN, 'key 17',
                    'send-lifetime 00:00:00 Jan 1 2020 infinite',
                    'accept-lifetime 00:00:00 Jan 1 2020 infinite'])
        self.try_ce('sha07-lifetime-key18', ['key chain ' + CHAIN, 'key 18',
                    'send-lifetime 00:00:00 Jan 1 2020 infinite',
                    'accept-lifetime 00:00:00 Jan 1 2020 infinite'])
        self.config('sha07-before-config')

    def expire_send17(self):
        self.try_ce('sha07-expire-send17', ['key chain ' + CHAIN, 'key 17',
                    'send-lifetime 00:00:00 Jan 1 2000 00:00:00 Jan 2 2000'])
        self.config('sha07-after-config')

    def invalidate_accept18(self):
        self.try_ce('sha08-expire-accept18', ['key chain ' + CHAIN, 'key 18',
                    'accept-lifetime 00:00:00 Jan 1 2000 00:00:00 Jan 2 2000'])
        self.config('sha08-after-config')

    def direct_ipv6(self):
        password = self.spec['password']
        self.ce_config(['ipv6 unicast-routing', 'router eigrp SHA256TEST',
                        'address-family ipv6 unicast autonomous-system 4473',
                        'eigrp router-id 10.255.0.2',
                        'af-interface GigabitEthernet2',
                        f'authentication mode hmac-sha-256 0 {password}',
                        'no passive-interface', 'no shutdown',
                        'exit-af-interface', 'af-interface Loopback0',
                        'passive-interface', 'no shutdown',
                        'exit-af-interface', 'no shutdown'])
        self.oe_config(['router eigrp OpenEIGRP',
                        'address-family ipv6 unicast autonomous-system 4473',
                        'eigrp router-id 10.255.0.1',
                        'af-interface eth1',
                        f'authentication mode hmac-sha-256 0 {password}',
                        'no passive-interface', 'no shutdown',
                        'exit-af-interface', 'af-interface lo',
                        'passive-interface', 'no shutdown',
                        'exit-af-interface', 'no shutdown'])
        self.config('sha09-after-config')

    def ipv6_ready(self):
        self.peers('ipv6', True, 150)
        def read():
            return {role: rib_prefixes(self.routes(role, 'ipv6'), role,
                                       'ipv6', 'internal') for role in ROLES}
        routes = self.wait(read, lambda found: all(ipaddress.ip_network(self.spec['nodes'][
            'ce' if role == 'oe' else 'oe']['ipv6_route']) in found[role]
            for role in ROLES), 120)
        return {role: sorted(map(str, networks)) for role, networks in routes.items()}

    def collect(self):
        for role, container in (('oe', self.oe), ('ce', self.ce)):
            self.save(role + '-container.log', command(['docker', 'logs', container],
                      timeout=30, check=False))
        try:
            self.save('cisco-debug-stop.log', self.ce_cli('undebug all'))
        except Exception as exc:
            self.save('cisco-debug-stop.log', str(exc) + '\n')


def assess(report, lab, analysis, phases):
    objectives = report['objectives']
    attempts = lab.attempts
    packets = analysis['phases']

    def outcome(case, phase, cfg, *, needs_chain=True):
        profile = packets.get(phase)
        if profile is None:
            objectives[case] = result('BLOCKED', reason=f'no {phase} capture interval')
            return None
        retained = 'authentication key-chain ' + CHAIN in cfg
        direct = 'authentication mode hmac-sha-256 ' in cfg
        finding = classify_keychain(profile, direct_retained=direct,
                                    keychain_retained=retained) if needs_chain else None
        if profile['packets'] < 2:
            objectives[case] = result('FAIL', finding='INCONCLUSIVE_NO_TRAFFIC',
                                      wire=profile)
        else:
            objectives[case] = result('PASS', finding=finding, wire=profile,
                                      keychain_retained=retained,
                                      direct_password_retained=direct)
        return finding

    control = packets.get('baseline', {})
    if not (control.get('packets_with_sha256', 0) >= 2 and
            any(m['secret'] == 'direct' for m in control.get('hmac_matches', [])) and
            control.get('packets') == control.get('packets_with_valid_checksum')):
        report['control_error'] = 'Cisco baseline HMAC/checksum capture unverified'
        for case in CASES:
            objectives[case] = result('BLOCKED', reason=report['control_error'])
        return
    report['control_wire'] = control
    cfg05 = (lab.artifacts / 'sha05-after-config-ce-config.log').read_text()
    cfg06 = (lab.artifacts / 'sha06-after-config-ce-config.log').read_text()
    finding05 = outcome('SHA-05', 'sha05', cfg05)
    finding06 = outcome('SHA-06', 'sha06', cfg06)
    # Unsupported configurations must be reported as such, not as proof of
    # any lifetime/receive behavior. Rejected commands remain in attempts.
    # Reevaluate every post-keychain phase. A keychain SHA256 packet may
    # appear only after a lifetime or key-selection change, not at SHA-06.
    sha_profile = (finding05 in ('SHA256_KEYCHAIN_KEY_CANDIDATE',
                                 'SHA256_UNEXPLAINED_DIGEST') or
                   finding06 in ('SHA256_KEYCHAIN_KEY_CANDIDATE',
                                  'SHA256_UNEXPLAINED_DIGEST',
                                  'INCONCLUSIVE_DIRECT_REMAINS_ACTIVE') or
                   any(packets.get(name, {}).get('packets_with_sha256', 0) > 0
                       for name in ('sha07-before', 'sha07-after', 'sha08')))
    for case, names in (('SHA-07', ('sha07-before', 'sha07-after')),
                        ('SHA-08', ('sha08',))):
        evidence = {n: packets.get(n) for n in names}
        accepted = {k: v['accepted_by_cli'] for k, v in attempts.items()
                    if k.startswith(case.lower().replace('-', ''))}
        # A retained keychain does not enable SHA256 without authentication mode.
        # Treat absent mode as a prerequisite failure, not evidence of rollover.
        config = {}
        for name in names:
            # SHA-08 saves its post-change config under sha08-after-config.
            snapshot = 'sha08-after-config' if name == 'sha08' else name + '-config'
            path = lab.artifacts / (snapshot + '-ce-config.log')
            config[name] = path.read_text() if path.is_file() else ''
        if any(p is None or p['packets'] < 2 for p in evidence.values()):
            objectives[case] = result('FAIL', finding='INCONCLUSIVE_NO_TRAFFIC',
                                      wire=evidence, cli=accepted)
        elif not all('authentication mode hmac-sha-256 ' in config[n] and
                     'authentication key-chain ' + CHAIN in config[n]
                     for n in names):
            objectives[case] = result('BLOCKED', finding='SHA256_MODE_NOT_RETAINED',
                wire=evidence, cli=accepted,
                reason='must retain both SHA256 mode and keychain throughout key tests')
        elif any(p['packets_with_sha256'] < 2 for p in evidence.values()):
            objectives[case] = result('BLOCKED', finding='NO_SHA256_KEYCHAIN_TRAFFIC',
                wire=evidence, cli=accepted,
                reason='key lifetimes cannot be tested using unauthenticated packets')
        elif sha_profile:
            ids = {n: evidence[n]['key_ids'] for n in names}
            objectives[case] = result('BLOCKED',
                finding='NEEDS_CISCO_SHA256_KEYCHAIN_RECEIVE_PEER', wire=evidence,
                cli=accepted, transmitted_key_ids=ids,
                reason='transmitted key IDs do not establish receive acceptance or rollover')
        else:
            objectives[case] = result('BLOCKED',
                finding='UNCLASSIFIED_SHA256_KEYCHAIN_WIRE', wire=evidence,
                cli=accepted, reason='cannot establish keychain receive behavior')
    report['keychain_classification'] = (
        'POTENTIAL_SHA256_KEYCHAIN_PROFILE_NEEDS_CISCO_PEER' if sha_profile else
        'KEYCHAIN_NOT_CONFIGURED_OR_RETAINED' if finding05 == 'KEYCHAIN_NOT_RETAINED'
        or finding06 == 'KEYCHAIN_NOT_RETAINED' else
        'NON_SHA256_KEYCHAIN_WIRE_ON_TESTED_RELEASE'
        if finding05 and finding06 else 'INCONCLUSIVE')
    report['keychain_cli_attempts'] = attempts
    evidence = packets.get('sha09')
    ipv6 = report.get('ipv6_routes')
    peer = analysis.get('openeigrp_ipv6_wire', {})
    report['ipv6_hmac_sources'] = {
        'cisco': analysis.get('cisco_ipv6_source'),
        'openeigrp': analysis.get('openeigrp_ipv6_source')}
    if evidence is None:
        objectives['SHA-09'] = result('BLOCKED', reason='IPv6 phase not reached')
    else:
        verified = (evidence['packets_with_sha256'] >= 2 and
                    any(m['secret'] == 'direct' for m in evidence['hmac_matches']) and
                    evidence['packets'] == evidence['packets_with_valid_checksum'])
        good = verified and ipv6 is not None
        cisco_upper = any(m['secret'] == 'direct' and
            m['profile'] == 'open-text-uppercase-ipv6/zero-checksum/full'
            for m in evidence['hmac_matches'])
        oe_lower = any(m['profile'] == 'open-text/zero-checksum/full'
            for m in peer.get('hmac_matches', []))
        if good:
            finding = 'IPV6_DIRECT_VERIFIED'
        elif verified and cisco_upper and oe_lower:
            finding = 'IPV6_SOURCE_TEXT_CASE_MISMATCH'
        elif verified:
            finding = 'IPV6_HMAC_VERIFIED_ADJACENCY_FAILED'
        else:
            finding = 'INCONCLUSIVE_IPV6_HMAC'
        objectives['SHA-09'] = result('PASS' if good else 'FAIL',
            finding=finding, wire=evidence, open_eigrp_wire=peer,
            routes=ipv6, source_format_evidence={
                'cisco_uppercase': cisco_upper,
                'openeigrp_lowercase': oe_lower})


def execute(lab, report, spec):
    phases = {}
    pcap = lab.artifacts / 'cisco-sha256-stage-c.pcap'
    marker = lab.artifacts / 'cisco-sha256-stage-c.capture.json'
    captured = False
    baseline = False
    try:
        report['image'] = lab.deploy()
        version = lab.ce_cli('show version')
        lab.save('cisco-version-before-auth.log', version)
        require(CISCO_VERSION in version, 'wrong Cisco reference version')
        try:
            lab.save('cisco-clock.log', lab.ce_cli('show clock detail'))
        except Exception as exc:
            lab.save('cisco-clock.log', 'clock unavailable: ' + str(exc) + '\n')
        lab.snapshot('pre-auth')
        capture.start('eth1', pcap, marker, container=lab.oe)
        captured = True
        lab.phase(phases, 'baseline', lab.direct_ipv4)
        baseline = True
        try:
            lab.save('cisco-debug-start.log', lab.ce_cli('debug eigrp packets'))
        except Exception as exc:
            lab.save('cisco-debug-start.log', 'optional debugging unavailable: ' + str(exc))
        lab.phase(phases, 'sha05', lab.attach_chain)
        lab.phase(phases, 'sha06', lab.remove_direct)
        lab.phase(phases, 'sha07-before', lab.rollover)
        lab.phase(phases, 'sha07-after', lab.expire_send17)
        lab.phase(phases, 'sha08', lab.invalidate_accept18)
        phases['sha09'] = {'begin': time.time()}
        lab.direct_ipv6()
        phases['sha09']['settled'] = time.time()
        try:
            report['ipv6_routes'] = lab.ipv6_ready()
        except Exception as exc:
            report['ipv6_error'] = str(exc)
        # Observe at least two IPv6 Hellos even when neighbor setup fails.
        time.sleep(spec['probe_seconds'])
        phases['sha09']['end'] = time.time()
        lab.snapshot('sha09', 'ipv6')
    except Exception as exc:
        report['error'] = str(exc)
    finally:
        report['phases'] = phases
        report['baseline_established'] = baseline
        if captured:
            try:
                capture.stop(marker, require_packets=True)
                # Obtain the Cisco IPv6 source address from its actual interface,
                # rather than guessing from capture order (which also contains OE).
                ipv6_source, oe_ipv6_source = None, None
                if 'sha09' in phases:
                    try:
                        ipv6_source = lab.peer_address('oe', 'ipv6')
                        oe_ipv6_source = lab.peer_address('ce', 'ipv6')
                        lab.save('ipv6-sources.log',
                                 f'cisco={ipv6_source}\nopeneigrp={oe_ipv6_source}\n')
                    except Exception as exc:
                        lab.save('ipv6-sources.log', 'source unavailable: ' + str(exc))
                analysis = analyze(pcap, phases, spec, ipv6_source, oe_ipv6_source)
                lab.save('sha256-stage-c-wire.json', json.dumps(analysis, indent=2) + '\n')
                report['packet_counts'] = {p: v['packets'] for p, v in
                                           analysis['phases'].items()}
                if baseline:
                    assess(report, lab, analysis, phases)
            except Exception as exc:
                report['capture_error'] = str(exc)
        try:
            lab.snapshot('final', 'ipv6')
            lab.snapshot('final-ipv4')
            lab.collect()
        except Exception as exc:
            report['collection_error'] = str(exc)
    for case in CASES:
        report['objectives'].setdefault(case, result(
            'BLOCKED', reason=report.get('capture_error') or report.get('error') or
            'required packet or configuration evidence missing'))
    report['status'] = ('PASS' if all(report['objectives'][c]['status'] == 'PASS'
                                        for c in CASES) else 'FAIL')
    return report['status'] == 'PASS'


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--scenario', type=Path, required=True)
    parser.add_argument('--topology', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    args = parser.parse_args(argv)
    args.artifacts.mkdir(parents=True, exist_ok=True)
    report = {'scenario': '2R-sha256-cisco-stage-c', 'baseline': 'security-audit',
              'test_release': 'CSR1000v 17.03.06', 'objectives': {},
              'status': 'NOT_RUN'}
    try:
        spec = yaml.safe_load(args.scenario.read_text())
        validate(spec, yaml.safe_load(args.topology.read_text()))
        require_packet_access()
        passed = execute(StageCLab(args.topology, args.artifacts, spec), report, spec)
    except CapturePrerequisiteError as exc:
        report['error'] = str(exc)
        report['objectives'] = {case: result('BLOCKED', reason=str(exc)) for case in CASES}
        passed = False
    except Exception as exc:
        report['error'] = str(exc)
        report['objectives'] = {case: result('FAIL', reason=str(exc)) for case in CASES}
        passed = False
    report['required'] = CASES
    write_report(args.artifacts, report)
    for case in CASES:
        obj = report['objectives'][case]
        print(obj['status'], case, obj.get('finding', ''), flush=True)
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
