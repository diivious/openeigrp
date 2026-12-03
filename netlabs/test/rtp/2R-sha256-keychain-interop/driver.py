#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Cisco/OpenEIGRP HMAC-SHA256 keychain interoperability, IOS XE 17.03.06.

Uses proven Stage A netlab/capture/RTP checks, but verifies the *keychain*
HMAC separately from original PCAP bytes. No direct-password digest fallback.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import sys
import time

import yaml

COMMON = Path(__file__).resolve().parents[3] / 'common'
DIRECT = Path(__file__).resolve().parents[1] / '2R-sha256-cisco'
sys.path.insert(0, str(COMMON))
sys.path.insert(0, str(DIRECT))
from interop import CapturePrerequisiteError, require_packet_access, result, write_report
import capture
import wire
from cisco_sha256_keychain_derive import pcap_packets, verify

stage_spec = importlib.util.spec_from_file_location('oe05_direct_stage_a', DIRECT / 'driver.py')
stage = importlib.util.module_from_spec(stage_spec)
stage_spec.loader.exec_module(stage)

CASES = ('KC-OE-01', 'KC-OE-02', 'KC-OE-03', 'KC-OE-04')
ROLES = ('oe', 'ce')


def require(ok, reason):
    if not ok:
        raise AssertionError(reason)


def validate(spec, topology):
    require(spec.get('schema') == 'openeigrp-cisco-sha256-keychain-interop/v1' and
            spec.get('name') == '2R-sha256-keychain-interop', 'invalid scenario')
    require(tuple(spec.get('objectives', [])) == CASES and
            spec.get('asn') == 4473 and spec.get('family') == 'ipv4',
            'unexpected objectives/family')
    require(spec.get('password') == 'LabSHA256Secret' and
            spec.get('mismatch_password') == 'LabSHA256Mismatch' and
            spec.get('keychain') == 'OE05SHA' and
            spec.get('key_id') == 17 and
            spec.get('key_string') == 'LabSHA256Key17', 'unexpected lab keys')
    require(topology.get('name') == 'eigrp-shak', 'unexpected netlab topology')
    stage_specification = dict(spec, schema='openeigrp-live-sha256-diagnostic/v1',
                               name='2R-sha256-cisco',
                               objectives=list(stage.CASES))
    stage_topology = dict(topology, name='eigrp-2r-sha')
    stage.validate(stage_specification, stage_topology)


class KeychainLab(stage.ShaLab):
    def configure_direct(self):
        """Enable the combined Cisco SHA256 profile only after capture starts."""
        chain = self.spec['keychain']
        key_id = self.spec['key_id']
        key = self.spec['key_string']
        password = self.spec['password']
        oe = self.spec['nodes']['oe']
        ce = self.spec['nodes']['ce']
        self.oe_config([f'key chain {chain}', f'key {key_id}', f'key-string {key}'])
        self.ce_config([f'key chain {chain}', f'key {key_id}', f'key-string {key}',
                        'exit', 'exit'])
        self.oe_config(['router eigrp OpenEIGRP',
                        'address-family ipv4 unicast autonomous-system 4473',
                        f'eigrp router-id {oe["router_id"]}',
                        f'network {oe["address"]} 0.0.0.0',
                        f'network {oe["router_id"]} 0.0.0.0',
                        'af-interface eth1',
                        f'authentication mode hmac-sha-256 0 {password}',
                        f'authentication key-chain {chain}',
                        'no passive-interface', 'no shutdown',
                        'exit-af-interface', 'no shutdown'])
        self.ce_config(['router eigrp SHA256TEST',
                        'address-family ipv4 unicast autonomous-system 4473',
                        f'eigrp router-id {ce["router_id"]}',
                        f'network {ce["address"]} 0.0.0.0',
                        f'network {ce["router_id"]} 0.0.0.0',
                        'af-interface GigabitEthernet2',
                        f'authentication mode hmac-sha-256 0 {password}',
                        f'authentication key-chain {chain}',
                        'no passive-interface', 'no shutdown',
                        'exit-af-interface', 'no shutdown'])
        for role, output in (('oe', self.oe_cli('show running-config')),
                             ('cisco', self.ce_cli('show running-config'))):
            self.save(f'{role}-matching-keychain-config.log', output)
            require(f'authentication key-chain {chain}' in output and
                    'authentication mode hmac-sha-256 ' in output and
                    f'key chain {chain}' in output,
                    f'{role}: combined SHA256 keychain config not retained')
        if self.spec['diagnostics']['cisco_packet_debug']:
            try:
                self.ce_config(['logging buffered 65536 debugging'])
                self.save('cisco-debug-start.log', self.ce_cli('debug eigrp packets'))
            except Exception as exc:
                self.save('cisco-debug-start.log', f'optional debug unavailable: {exc}\n')

    def cisco_password_set(self, password):
        super().cisco_password_set(password)
        cfg = self.ce_cli('show running-config')
        require('authentication key-chain ' + self.spec['keychain'] in cfg,
                'Cisco keychain disappeared during password transition')
        self.save('cisco-keychain-after-password-change.log', cfg)


def digest_evidence(pcap, spec, phases):
    """Verify both senders' keychain HMACs using original PCAP payloads."""
    from collections import Counter
    counts = Counter()
    records = []
    sources = {spec['nodes'][role]['address'] for role in ROLES}
    for entry in pcap_packets(pcap):
        if entry['source'] not in sources:
            continue
        when = entry['timestamp']
        if not (phases['configured'] <= when < phases['end']):
            continue
        # Skip credential transitions; old signed packets may still be in
        # flight. Assess only the matching, settled configuration windows.
        if phases.get('mismatch', float('inf')) <= when < phases.get('recovered_configured', float('inf')):
            continue
        info = verify(entry['packet'], entry['source'], spec['password'],
                      {str(spec['key_id']): spec['key_string']})
        if not info['authenticated']:
            continue
        require(info.get('valid') and info['key_id'] == spec['key_id'],
                'keychain digest mismatch at PCAP record %d from %s' %
                (entry['record'], entry['source']))
        period = 'recovery' if when >= phases.get('recovered_configured', float('inf')) else 'control'
        counts[(period, entry['source'], info['opcode'])] += 1
        records.append({'pcap_record': entry['record'], 'phase': period,
                        'source': entry['source'], 'key_id': info['key_id'],
                        'opcode': info['opcode'], 'checksum_ok': info['checksum_ok']})
    for period in ('control', 'recovery'):
        for source in sources:
            require(counts[(period, source, 'HELLO')] >= 2,
                    f'{period}: missing independently verified Hellos from {source}')
    for source in sources:
        require(counts[('control', source, 'UPDATE')] >= 2,
                f'missing independently verified UPDATEs from {source}')
    return {'packets': len(records), 'counts': {
        '/'.join(key): value for key, value in sorted(counts.items())},
        'records': records}


def execute(lab, report, spec):
    phases = {}
    pcap = lab.artifacts / 'cisco-openeigrp-sha256-keychain.pcap'
    marker = lab.artifacts / 'cisco-openeigrp-sha256-keychain.capture.json'
    captured = False
    base = mismatch = recovery = False
    data = None
    routes = []
    try:
        report['image'] = lab.deploy()
        version = lab.ce_cli('show version')
        lab.save('cisco-version.log', version)
        require('17.03.06' in version, 'unsupported Cisco reference release')
        lab.snapshot('pre-auth')
        capture.start('eth1', pcap, marker, container=lab.oe)
        captured = True
        phases['auth'] = time.time()
        lab.configure_direct()
        phases['configured'] = time.time()
        lab.stable_neighbors()
        lab.snapshot('matching-neighbors')
        phases['route'] = time.time()
        for role in ROLES:
            lab.route_add(role)
        lab.remote_routes(True)
        lab.stable_neighbors()
        lab.snapshot('matching-routes')
        base = True
        phases['mismatch'] = time.time()
        lab.cisco_password_set(spec['mismatch_password'])
        lab.has_neighbors(False)
        lab.remote_routes(False)
        lab.snapshot('mismatched')
        mismatch = True
        phases['recover'] = time.time()
        lab.cisco_password_set(spec['password'])
        phases['recovered_configured'] = time.time()
        lab.stable_neighbors()
        lab.remote_routes(True)
        time.sleep(7)
        lab.stable_neighbors()
        lab.snapshot('recovered')
        recovery = True
    except Exception as exc:
        report['error'] = str(exc)
    finally:
        phases['end'] = time.time()
        report['phases'] = phases
        if captured:
            try:
                capture.stop(marker, require_packets=True)
                data = stage.sha256_wire.analyze(pcap, spec['password'],
                    {spec['nodes'][role]['address'] for role in ROLES})
                lab.save('sha256-keychain-packets.json', json.dumps(data, indent=2) + '\n')
                routes, errors = wire.read_pcap(pcap, strict=True)
                require(not errors, 'EIGRP packet decoding errors')
            except Exception as exc:
                report['capture_error'] = str(exc)
        try:
            lab.snapshot('final')
            lab.collect_logs()
        except Exception as exc:
            report['snapshot_or_log_error'] = str(exc)

    if data:
        try:
            require(base, 'matching adjacency/routes missing')
            report['wire'] = stage.verify_wire(data['packets'], routes, spec, phases,
                                               through='route')
            report['objectives'][CASES[0]] = result('PASS', routes='bidirectional',
                                                    rtp='bidirectional')
        except Exception as exc:
            report['objectives'][CASES[0]] = result('FAIL', reason=str(exc))
        if not base:
            report['objectives'][CASES[1]] = result('BLOCKED', reason='control failed')
        else:
            try:
                require(mismatch, 'negative phase missing')
                report['objectives'][CASES[1]] = result('PASS', neighbors='down',
                                                        routes='withdrawn')
            except Exception as exc:
                report['objectives'][CASES[1]] = result('FAIL', reason=str(exc))
        if not mismatch:
            report['objectives'][CASES[2]] = result('BLOCKED', reason='mismatch blocked')
        else:
            report['objectives'][CASES[2]] = result('PASS' if recovery else 'FAIL',
                neighbors='restored' if recovery else 'missing')
        try:
            evidence = digest_evidence(pcap, spec, phases)
            report['digest'] = evidence
            lab.save('sha256-keychain-digests.json', json.dumps(evidence, indent=2) + '\n')
            report['objectives'][CASES[3]] = result('PASS', packets=evidence['packets'])
        except Exception as exc:
            report['objectives'][CASES[3]] = result('FAIL', reason=str(exc))
    for case in CASES:
        report['objectives'].setdefault(case, result('BLOCKED', reason=report.get(
            'error') or report.get('capture_error') or 'required phase incomplete'))
    report['status'] = ('PASS' if all(report['objectives'][case]['status'] == 'PASS'
                                     for case in CASES) else 'FAIL')
    return report['status'] == 'PASS'


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--scenario', required=True, type=Path)
    parser.add_argument('--topology', required=True, type=Path)
    parser.add_argument('--artifacts', required=True, type=Path)
    args = parser.parse_args(argv)
    args.artifacts.mkdir(parents=True, exist_ok=True)
    report = {'scenario': '2R-sha256-keychain-interop', 'baseline': 'security-audit',
              'test_release': 'CSR1000v 17.03.06', 'objectives': {}, 'status': 'NOT_RUN'}
    try:
        spec = yaml.safe_load(args.scenario.read_text())
        validate(spec, yaml.safe_load(args.topology.read_text()))
        require_packet_access()
        lab = KeychainLab(args.topology, args.artifacts, spec)
        passed = execute(lab, report, spec)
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
        print(report['objectives'][case]['status'], case, flush=True)
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
