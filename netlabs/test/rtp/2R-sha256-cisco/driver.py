#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Stage A Cisco CSR1000v / OpenEIGRP direct-password SHA256 experiment.

Native runner owns teardown. One continuous capture precedes authentication.
Protocol gates check independent bidirectional traffic and installed routes;
independent HMAC analysis cannot silently alter production authentication.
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
                     result, rib_prefixes, write_report)
import capture
import wire
import sha256_wire

CASES = ('SHA-01', 'SHA-02', 'SHA-03', 'SHA-04')
ROLES = ('oe', 'ce')
ORIGIN = 'shart0'
ORIGIN_PEER = 'shart1'
MULTICAST = '224.0.0.10'


def require(value, message):
    if not value:
        raise AssertionError(message)


def validate(spec, topology):
    require(spec.get('schema') == 'openeigrp-live-sha256-diagnostic/v1', 'invalid schema')
    require(spec.get('name') == '2R-sha256-cisco', 'invalid scenario name')
    require(spec.get('family') == 'ipv4' and spec.get('asn') == 4473, 'unsupported family/AS')
    require(tuple(spec.get('objectives', [])) == CASES, 'unexpected objectives')
    require(tuple(spec.get('nodes', {})) == ROLES, 'incorrect router roles')
    require(spec.get('password') == 'LabSHA256Secret' and
            spec.get('mismatch_password') == 'LabSHA256Mismatch' and
            spec['password'] != spec['mismatch_password'], 'unsafe/unknown lab fixture')
    require(spec.get('origin') == {'kind': 'veth', 'interface': ORIGIN,
                                    'peer': ORIGIN_PEER}, 'dedicated route origin required')
    require(spec.get('diagnostics') == {'cisco_packet_debug': True},
            'Cisco packet/debug collection required')
    require(topology.get('provider') == 'clab' and
            topology.get('name') == 'eigrp-2r-sha', 'unexpected native topology')
    require(re.fullmatch(r'eigrp-[a-z0-9-]{1,10}', topology['name']),
            'netlab name exceeds preflight limit')
    nodes = topology.get('nodes', {})
    require(set(nodes) == {'oe', 'csr'} and nodes['oe'].get('device') == 'frr' and
            nodes['csr'].get('device') == 'csr', 'requires one OE and one Cisco node')
    require(not topology.get('module') and
            all(not value.get('config') for value in nodes.values()),
            'EIGRP must remain disabled until capture starts')
    require(len(topology.get('links', [])) == 1, 'expected one transit link')
    for role in ROLES:
        item = spec['nodes'][role]
        peer = spec['nodes']['ce' if role == 'oe' else 'oe']
        require(item['neighbor'] == peer['address'], 'neighbor IP mismatch')
        require(ipaddress.ip_network(item['advertised'], strict=True).prefixlen == 32,
                'dedicated routes must be host prefixes')
        topo_node = 'oe' if role == 'oe' else 'csr'
        require(topology['links'][0][topo_node]['ipv4'] == item['address'] + '/30',
                'link IP mismatch')


class ShaLab(Lab):
    def __init__(self, topology, artifacts, spec):
        super().__init__(topology, artifacts)
        self.spec = spec
        self.origin_created = False

    def _wait_ce(self, seconds):
        address = re.escape(self.spec['nodes']['ce']['address'])
        return self.wait(lambda: self.ce_cli('show ip interface brief'),
                         lambda output: any(re.search(
                             r'^GigabitEthernet2\s+' + address + r'\s+.*\bup\s+up\s*$',
                             line.strip()) for line in output.splitlines()), seconds)

    def configure_direct(self):
        password = self.spec['password']
        oe = self.spec['nodes']['oe']
        ce = self.spec['nodes']['ce']
        # The direct-password form does not configure a keychain.
        self.oe_config(['router eigrp OpenEIGRP',
                        'address-family ipv4 unicast autonomous-system 4473',
                        f'eigrp router-id {oe["router_id"]}',
                        f'network {oe["address"]} 0.0.0.0',
                        f'network {oe["router_id"]} 0.0.0.0',
                        'af-interface eth1',
                        f'authentication mode hmac-sha-256 0 {password}',
                        'no passive-interface', 'no shutdown',
                        'exit-af-interface', 'no shutdown'])
        self.ce_config(['router eigrp SHA256TEST',
                        'address-family ipv4 unicast autonomous-system 4473',
                        f'eigrp router-id {ce["router_id"]}',
                        f'network {ce["address"]} 0.0.0.0',
                        f'network {ce["router_id"]} 0.0.0.0',
                        'af-interface GigabitEthernet2',
                        f'authentication mode hmac-sha-256 0 {password}',
                        'no passive-interface', 'no shutdown',
                        'exit-af-interface', 'no shutdown'])
        oe_config = self.oe_cli('show running-config')
        ce_config = self.ce_cli('show running-config')
        self.save('oe-matching-config.log', oe_config)
        self.save('cisco-matching-config.log', ce_config)
        require('authentication mode hmac-sha-256 0 ' + password in oe_config,
                'OE SHA256 direct password not retained')
        # IOS may render a configured type-0 password as type 7 after
        # password-encryption. Preserve the exact running config as evidence.
        require('authentication mode hmac-sha-256 ' in ce_config and
                'router eigrp SHA256TEST' in ce_config,
                'Cisco SHA256 direct-password mode not retained')
        if self.spec['diagnostics']['cisco_packet_debug']:
            try:
                self.ce_config(['logging buffered 65536 debugging'])
                self.save('cisco-debug-start.log', self.ce_cli('debug eigrp packets'))
            except Exception as exc:
                self.save('cisco-debug-start.log', f'optional IOS debug unavailable: {exc}\n')

    def cisco_password_set(self, password):
        self.ce_config(['router eigrp SHA256TEST',
                        'address-family ipv4 unicast autonomous-system 4473',
                        'af-interface GigabitEthernet2',
                        f'authentication mode hmac-sha-256 0 {password}'])
        output = self.ce_cli('show running-config')
        self.save('cisco-current-config.log', output)
        require('authentication mode hmac-sha-256 ' in output,
                'Cisco SHA256 mode missing after password change')

    def has_neighbors(self, present):
        def observed():
            return {role: self.neighbor(role, 'ipv4') for role in ROLES}
        def expected(outputs):
            return all(bool(re.search(r'(?<![0-9.])' +
                                      re.escape(self.spec['nodes'][role]['neighbor']) +
                                      r'(?![0-9.])', outputs[role])) == present
                       for role in ROLES)
        return self.wait(observed, expected, 120 if present else 100)

    def stable_neighbors(self):
        self.has_neighbors(True)
        # Two independent snapshots, separated by longer than a Hello interval.
        time.sleep(7)
        self.has_neighbors(True)

    def origin_prepare(self):
        if self.origin_created:
            return
        for parts in (('link', 'add', ORIGIN, 'type', 'veth', 'peer', 'name', ORIGIN_PEER),
                      ('link', 'set', ORIGIN_PEER, 'up'),
                      ('link', 'set', ORIGIN, 'up'),
                      ('address', 'add', self.spec['nodes']['oe']['advertised'],
                       'dev', ORIGIN)):
            command(['docker', 'exec', self.oe, 'ip', *parts])
        self.origin_created = True

    def route_add(self, role):
        prefix = self.spec['nodes'][role]['advertised']
        address = prefix.split('/')[0]
        if role == 'oe':
            self.origin_prepare()
            self.oe_config(['router eigrp OpenEIGRP',
                            'address-family ipv4 unicast autonomous-system 4473',
                            'af-interface ' + ORIGIN, 'passive-interface',
                            'exit-af-interface', f'network {address} 0.0.0.0'])
            self.wait(lambda: self.oe_cli(
                f'show eigrp address-family ipv4 topology 4473 {prefix}'),
                lambda text: 'via Connected, ' + ORIGIN in text, 45)
        elif role == 'ce':
            self.ce_config(['interface Loopback100',
                            f'ip address {address} 255.255.255.255',
                            'no shutdown', 'exit',
                            'router eigrp SHA256TEST',
                            'address-family ipv4 unicast autonomous-system 4473',
                            f'network {address} 0.0.0.0'])
        else:
            raise ValueError('unknown origin role')

    def remote_routes(self, present):
        def read():
            return {role: rib_prefixes(self.routes(role, 'ipv4'), role,
                                       'ipv4', 'internal') for role in ROLES}
        def verify(values):
            return all((ipaddress.ip_network(self.spec['nodes'][
                'ce' if role == 'oe' else 'oe']['advertised']) in values[role]) == present
                       for role in ROLES)
        self.wait(read, verify, 150 if present else 100)

    def snapshot(self, phase):
        for role in ROLES:
            for name, command_line in (
                ('neighbors', 'show eigrp address-family ipv4 4473 neighbors'
                 if role == 'oe' else 'show ip eigrp neighbors'),
                ('rib', 'show ip route eigrp'),
                ('topology', 'show eigrp address-family ipv4 topology 4473'
                 if role == 'oe' else 'show ip eigrp topology'),
                ('traffic', 'show ip eigrp traffic' if role == 'ce'
                 else 'show eigrp address-family ipv4 4473 traffic'),
                ('logging', 'show logging'),
                ('config', 'show running-config')):
                try:
                    output = self.oe_cli(command_line) if role == 'oe' else self.ce_cli(command_line)
                except Exception as exc:
                    output = f'CLI unavailable: {exc}\n'
                self.save(f'{phase}-{role}-{name}.log', output)

    def collect_logs(self):
        try:
            self.save('cisco-debug-stop.log', self.ce_cli('undebug all'))
        except Exception as exc:
            self.save('cisco-debug-stop.log', f'optional IOS undebug failed: {exc}\n')
        for role, container in (('oe', self.oe), ('cisco', self.ce)):
            self.save(f'{role}-container.log', command(['docker', 'logs', container],
                      timeout=30, check=False))
            self.save(f'{role}-docker-state.json', command(
                ['docker', 'inspect', '--format', '{{json .State}}', container],
                timeout=20, check=False))
        self.save('docker-stats.log', command(
            ['docker', 'stats', '--no-stream', '--format',
             '{{.Name}} CPU={{.CPUPerc}} MEM={{.MemUsage}}', self.oe, self.ce],
            timeout=40, check=False))


def authenticated(event):
    return (event['auth'] is not None and event['auth'].get('sha256_shape') is True)


def acknowledged(events, sender, peer, start, end):
    """ACKs may be unauthenticated, header-only HELLOs; match RTP identity."""
    return bool(sender['rtp_sequence'] and any(
        p['source'] == peer and p['destination'] == sender['source'] and
        p['ack'] == sender['rtp_sequence'] and
        start <= p['timestamp'] < end and p['timestamp'] >= sender['timestamp']
        for p in events))


def verify_wire(events, routes, spec, phases, through='route'):
    """Check per-phase sender, multicast, INIT/EOT, route and RTP ACK evidence."""
    require(through in ('init', 'route', 'mismatch', 'recover'), 'unknown wire phase')
    require('auth' in phases and 'end' in phases, 'capture boundaries missing')
    for name in ('route', 'mismatch', 'recover'):
        if name not in phases:
            break
        require(phases['auth'] < phases[name] < phases['end'], 'invalid phase boundaries')
    end_init = phases.get('route', phases['end'])
    end_route = phases.get('mismatch', phases['end'])
    end_mismatch = phases.get('recover', phases['end'])
    summaries = {}
    for role in ROLES:
        source = spec['nodes'][role]['address']
        peer_role = 'ce' if role == 'oe' else 'oe'
        peer = spec['nodes'][peer_role]['address']
        from_src = [e for e in events if e['source'] == source and
                    e['asn'] == 4473 and e['version'] == 2]
        hello = [e for e in from_src if authenticated(e) and
                 e['opcode'] == 'HELLO' and e['destination'] == MULTICAST and
                 e['rtp_sequence'] == 0 and phases['auth'] <= e['timestamp'] < end_init]
        require(len(hello) >= 2, f'{role} missing two authenticated pre-route Hellos')
        init = [e for e in from_src if authenticated(e) and
                e['opcode'] == 'UPDATE' and e['flags'] & 1 and
                phases['auth'] <= e['timestamp'] < end_init]
        require(init and any(acknowledged(events, p, peer, phases['auth'], end_init)
                             for p in init), f'{role} missing INIT UPDATE/ACK')
        eot = [e for e in from_src if authenticated(e) and
               e['opcode'] == 'UPDATE' and e['flags'] & 8 and
               phases['auth'] <= e['timestamp'] < end_init]
        require(eot, f'{role} missing authenticated EOT UPDATE')
        record = {'hello': len(hello), 'init': len(init), 'eot': len(eot)}
        if through in ('route', 'mismatch', 'recover'):
            prefix = spec['nodes'][role]['advertised']
            route_packets = [e for e in routes if e['source'] == source and
                             e['opcode_name'] == 'UPDATE' and
                             phases['route'] <= e['timestamp'] < end_route and
                             any(prefix in tlv.get('prefixes', []) for tlv in e['tlvs'])]
            matching = [e for e in from_src if authenticated(e) and
                        e['opcode'] == 'UPDATE' and
                        phases['route'] <= e['timestamp'] < end_route and
                        any(abs(e['timestamp'] - p['timestamp']) < 0.000001 and
                            e['rtp_sequence'] == p['sequence'] for p in route_packets)]
            require(matching and any(acknowledged(events, p, peer, phases['route'], end_route)
                                     for p in matching),
                    f'{role} missing authenticated route UPDATE/ACK for {prefix}')
            record['routes'] = len(matching)
        if through in ('mismatch', 'recover'):
            mismatch_hello = [e for e in from_src if authenticated(e) and
                              e['opcode'] == 'HELLO' and
                              phases['mismatch'] <= e['timestamp'] < end_mismatch]
            require(mismatch_hello, f'{role} missing SHA256 traffic during mismatch')
            record['mismatch_hello'] = len(mismatch_hello)
        if through == 'recover':
            recovered = [e for e in from_src if authenticated(e) and
                         e['opcode'] == 'HELLO' and
                         phases['recover'] <= e['timestamp'] < phases['end']]
            require(len(recovered) >= 2, f'{role} missing two post-recovery Hellos')
            record['recovered_hello'] = len(recovered)
        summaries[role] = record
    return summaries


def digest_observations(data, routes, spec, phases):
    """Preserve Cisco digest evidence even if adjacency prevents route exchange.

    Only traffic captured with the matching password contributes to this
    assessment. A missing route-bearing UPDATE is recorded, not inferred.
    """
    require('auth' in phases and 'end' in phases, 'capture boundaries missing')
    source = spec['nodes']['ce']['address']
    cisco = [p for p in data['packets'] if p['source'] == source and
             phases['auth'] <= p['timestamp'] < phases.get('mismatch', phases['end']) and
             authenticated(p) and p['checksum_ok']]
    require(cisco, 'no canonical SHA256 TLV from Cisco in the matching-password phase')
    prefix = spec['nodes']['ce']['advertised']
    route_updates = []
    if 'route' in phases:
        route_updates = [p for p in routes if p['source'] == source and
                         p['opcode_name'] == 'UPDATE' and
                         phases['route'] <= p['timestamp'] < phases.get('mismatch', phases['end']) and
                         any(prefix in tlv.get('prefixes', []) for tlv in p['tlvs'])]
    groups = {
        'hello': [p for p in cisco if p['opcode'] == 'HELLO' and p['ack'] == 0],
        'init': [p for p in cisco if p['opcode'] == 'UPDATE' and p['flags'] & 1],
        'route_update': [p for p in cisco if p['opcode'] == 'UPDATE' and
                         any(abs(p['timestamp'] - r['timestamp']) < 0.000001 and
                             p['rtp_sequence'] == r['sequence'] for r in route_updates)],
    }
    hypotheses = {
        kind: sorted(set.intersection(*(set(p['auth']['matches']) for p in packets)))
        if packets else [] for kind, packets in groups.items()
    }
    present = [kind for kind, packets in groups.items() if packets]
    common = sorted(set.intersection(*(set(hypotheses[kind]) for kind in present))) if present else []
    return {
        'packet_counts': {kind: len(packets) for kind, packets in groups.items()},
        'matching_hypotheses_by_type': hypotheses,
        'matching_hypotheses_observed': common,
        'missing_packet_types': [kind for kind in groups if not groups[kind]],
        'key_ids': dict(Counter(str(p['auth']['key_id']) for p in cisco)),
        'auth_sequences': dict(Counter(str(p['auth']['auth_sequence']) for p in cisco)),
        'packets': len(cisco),
    }


def digest_evidence(data, routes, spec, phases):
    """Require matching Cisco HMACs across Hello, INIT and route UPDATE."""
    evidence = digest_observations(data, routes, spec, phases)
    require(not evidence['missing_packet_types'],
            'Cisco packet classes not captured: ' +
            ', '.join(evidence['missing_packet_types']))
    require(evidence['matching_hypotheses_observed'],
            'no single HMAC key/input hypothesis matches Cisco Hello/INIT/UPDATE')
    evidence['matching_hypotheses'] = evidence['matching_hypotheses_observed']
    return evidence


def execute(lab, report, spec):
    phases = {}
    pcap = lab.artifacts / 'cisco-openeigrp-sha256.pcap'
    marker = lab.artifacts / 'cisco-openeigrp-sha256.capture.json'
    captured = False
    data = None
    routes = []
    base = mismatch = recovered = False
    try:
        image = lab.deploy()
        report['image'] = image
        version = lab.ce_cli('show version')
        lab.save('cisco-version-before-auth.log', version)
        require('17.03.06' in version, 'CSR version is not IOS XE 17.03.06')
        lab.snapshot('pre-auth')
        capture.start('eth1', pcap, marker, container=lab.oe)
        captured = True
        phases['auth'] = time.time()
        lab.configure_direct()
        lab.stable_neighbors()
        lab.snapshot('matching-neighbors')
        phases['route'] = time.time()
        for role in ROLES:
            lab.route_add(role)
        lab.remote_routes(True)
        lab.stable_neighbors()
        base = True
        lab.snapshot('matching-routes')
        phases['mismatch'] = time.time()
        lab.cisco_password_set(spec['mismatch_password'])
        lab.has_neighbors(False)
        lab.remote_routes(False)
        # Capture at least one more Hello from each side after reported loss.
        time.sleep(7)
        lab.snapshot('mismatched')
        mismatch = True
        phases['recover'] = time.time()
        lab.cisco_password_set(spec['password'])
        lab.stable_neighbors()
        lab.remote_routes(True)
        time.sleep(7)
        lab.stable_neighbors()
        recovered = True
        lab.snapshot('recovered')
    except Exception as exc:
        report['error'] = str(exc)
    finally:
        phases['end'] = time.time()
        report['phases'] = phases
        if captured:
            try:
                capture.stop(marker, require_packets=True)
                data = sha256_wire.analyze(pcap, spec['password'],
                    {spec['nodes'][role]['address'] for role in ROLES})
                lab.save('sha256-packets.json', json.dumps(data, indent=2) + '\n')
                wrong = sha256_wire.analyze(pcap, spec['mismatch_password'],
                                           {spec['nodes']['ce']['address']})
                lab.save('cisco-mismatch-digest.json', json.dumps(wrong, indent=2) + '\n')
                routes, errors = wire.read_pcap(pcap, strict=True)
                require(not errors, 'EIGRP PCAP decoding errors')
            except Exception as exc:
                report['capture_error'] = str(exc)
        try:
            lab.snapshot('final')
        except Exception as exc:
            report['snapshot_error'] = str(exc)
        try:
            lab.collect_logs()
        except Exception as exc:
            report['logs_error'] = str(exc)

    if data:
        report['wire_sources'] = data['sources']
        try:
            require(all(p['checksum_ok'] for p in data['packets']),
                    'bad EIGRP checksum observed')
            require('route' in phases,
                    'bidirectional adjacency not established; route phase not reached')
            summary = verify_wire(data['packets'], routes, spec, phases, through='route')
            report['wire'] = summary
            require(base, 'matching phase adjacency/route not verified')
            report['objectives'][CASES[0]] = result('PASS', wire=summary,
                                                    routes='installed both directions')
        except Exception as exc:
            report['objectives'][CASES[0]] = result('FAIL', reason=str(exc))
        if not base:
            report['objectives'][CASES[1]] = result(
                'BLOCKED', reason='SHA-01 did not establish matching adjacency and routes')
        else:
            try:
                summary = verify_wire(data['packets'], routes, spec, phases, through='mismatch')
                require(mismatch, 'mismatch phase neighbor/route removal not verified')
                report['objectives'][CASES[1]] = result('PASS', wire=summary,
                                                        neighbors='both removed', routes='removed')
            except Exception as exc:
                report['objectives'][CASES[1]] = result('FAIL', reason=str(exc))
        if not mismatch:
            report['objectives'][CASES[2]] = result(
                'BLOCKED', reason='SHA-02 did not complete password mismatch phase')
        else:
            try:
                summary = verify_wire(data['packets'], routes, spec, phases, through='recover')
                require(recovered, 'restore phase neighbor/route recovery not verified')
                report['objectives'][CASES[2]] = result('PASS', wire=summary,
                                                        neighbors='both recovered', routes='reinstalled')
            except Exception as exc:
                report['objectives'][CASES[2]] = result('FAIL', reason=str(exc))
        try:
            report['digest'] = digest_observations(data, routes, spec, phases)
            evidence = digest_evidence(data, routes, spec, phases)
            report['objectives'][CASES[3]] = result('PASS', **evidence)
        except Exception as exc:
            blocked = (report.get('digest', {}).get('missing_packet_types')
                       and not base)
            report['objectives'][CASES[3]] = result(
                'BLOCKED' if blocked else 'FAIL', assessment='INCONCLUSIVE',
                reason=str(exc))

    for case in CASES:
        report['objectives'].setdefault(case, result(
            'BLOCKED' if case != CASES[0] and not base else 'FAIL',
            reason=report.get('capture_error') or report.get('error') or
                   'required Cisco wire evidence missing'))
    report['status'] = ('PASS' if all(report['objectives'][case]['status'] == 'PASS'
                                        for case in CASES) else 'FAIL')
    return report['status'] == 'PASS'


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--scenario', type=Path, required=True)
    parser.add_argument('--topology', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    args = parser.parse_args(argv)
    args.artifacts.mkdir(parents=True, exist_ok=True)
    report = {'scenario': '2R-sha256-cisco', 'baseline': 'security-audit',
              'test_release': 'CSR1000v 17.03.06', 'objectives': {}, 'status': 'NOT_RUN'}
    try:
        spec = yaml.safe_load(args.scenario.read_text())
        validate(spec, yaml.safe_load(args.topology.read_text()))
        require_packet_access()
        lab = ShaLab(args.topology, args.artifacts, spec)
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
