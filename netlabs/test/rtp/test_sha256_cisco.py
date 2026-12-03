#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Executable offline tests for Stage A SHA256 Cisco diagnostics and gates."""
import copy
import hashlib
import hmac
import importlib.util
import ipaddress
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[3]
CASE = ROOT / 'netlabs/test/rtp/2R-sha256-cisco'
SCENARIO = yaml.safe_load((CASE / 'scenario.yaml').read_text())
TOPOLOGY = yaml.safe_load((CASE / 'topology.yml').read_text())
sys.path.insert(0, str(CASE))
sys.path.insert(0, str(ROOT / 'netlabs/common'))
_spec = importlib.util.spec_from_file_location('oe05_sha256_driver', CASE / 'driver.py')
sha_driver = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sha_driver)
import sha256_wire as sha

A, B = '10.44.53.1', '10.44.53.2'
PASS = SCENARIO['password']
PHASES = {'auth': 0, 'route': 30, 'mismatch': 60, 'recover': 90, 'end': 130}


def make_packet(*, source=A, dest='224.0.0.10', opcode=5, sequence=0,
                ack=0, flags=0, password=PASS, crypto=0, key_id=0,
                post=b'', scope='full', with_auth=True):
    header = struct.pack('!BBHIIIHH', 2, opcode, 0, flags, sequence, ack, 0, 4473)
    auth = (struct.pack('!HHHHII', 2, 56, 3, 32, key_id, crypto) +
            bytes(8) + bytes(32)) if with_auth else b''
    packet = bytearray(header + auth + post)
    if with_auth:
        key = b'\n' + password.encode() + source.encode()
        length = 76 if scope == 'header-auth' else len(packet)
        digest = hmac.new(key, packet[:length], hashlib.sha256).digest()
        packet[44:76] = digest
    cs = sha.checksum(packet)
    packet[2:4] = struct.pack('!H', cs)
    return bytes(packet)


def ipv4(source, dest, packet):
    header = bytearray(20)
    header[0] = 0x45
    header[2:4] = struct.pack('!H', 20 + len(packet))
    header[8] = 1
    header[9] = 88
    header[12:16] = ipaddress.IPv4Address(source).packed
    header[16:20] = ipaddress.IPv4Address(dest).packed
    header[10:12] = struct.pack('!H', sha.checksum(header))
    return (b'\0' * 12 + b'\x08\0' + bytes(header) + packet)


def write_pcap(path, records):
    with Path(path).open('wb') as fd:
        fd.write(b'\xd4\xc3\xb2\xa1' + struct.pack('<HHiIII', 2, 4, 0, 0, 65535, 1))
        for timestamp, source, dest, packet in records:
            frame = ipv4(source, dest, packet)
            fd.write(struct.pack('<IIII', timestamp, 0, len(frame), len(frame)))
            fd.write(frame)


def event(role, opcode, timestamp, *, seq=0, ack=0, flags=0, dest=None,
          auth=True, matches=None):
    src = A if role == 'oe' else B
    other = B if role == 'oe' else A
    return {'source': src, 'destination': dest or (other if opcode == 'UPDATE'
            else '224.0.0.10'), 'timestamp': timestamp, 'opcode': opcode,
            'rtp_sequence': seq, 'ack': ack, 'flags': flags, 'asn': 4473,
            'version': 2, 'checksum_ok': True, 'auth':
            {'sha256_shape': True, 'matches': matches or ['open-text/zero-checksum/full'],
             'key_id': 0, 'auth_sequence': 0} if auth else None}


def exchange():
    events, routes = [], []
    for role, initial in (('oe', 10), ('ce', 20)):
        peer = 'ce' if role == 'oe' else 'oe'
        for timepoint in (2, 9, 20):
            events.append(event(role, 'HELLO', timepoint))
        events.append(event(role, 'UPDATE', 23, seq=initial + 1, flags=1))
        events.append(event(peer, 'HELLO', 24, ack=initial + 1, auth=False,
                            dest=A if role == 'oe' else B))
        events.append(event(role, 'UPDATE', 25, seq=initial + 2, flags=8))
        events.append(event(role, 'UPDATE', 40, seq=initial + 3))
        events.append(event(peer, 'HELLO', 41, ack=initial + 3, auth=False,
                            dest=A if role == 'oe' else B))
        routes.append({'source': A if role == 'oe' else B, 'timestamp': 40,
                       'opcode_name': 'UPDATE', 'sequence': initial + 3,
                       'tlvs': [{'prefixes': [SCENARIO['nodes'][role]['advertised']]}]})
        events.append(event(role, 'HELLO', 65))
        events.append(event(role, 'HELLO', 95))
        events.append(event(role, 'HELLO', 110))
    return events, routes


class Sha256DiagnosticTests(unittest.TestCase):
    def test_preflight_uses_named_cisco_and_frr_routers(self):
        sha_driver.validate(SCENARIO, TOPOLOGY)

    def test_preflight_rejects_enabled_eigrp_or_unexpected_link(self):
        bad = copy.deepcopy(TOPOLOGY)
        bad['module'] = ['eigrp']
        with self.assertRaisesRegex(AssertionError, 'disabled until capture'):
            sha_driver.validate(SCENARIO, bad)
        bad = copy.deepcopy(TOPOLOGY)
        bad['links'][0]['csr']['ipv4'] = '10.0.0.2/30'
        with self.assertRaisesRegex(AssertionError, 'link IP mismatch'):
            sha_driver.validate(SCENARIO, bad)

    def test_scenario_stage_has_only_dependencies_staged_by_remote_runner(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'netlabs/test/rtp/2R-sha256-cisco'
            shutil.copytree(CASE, target, ignore=shutil.ignore_patterns('__pycache__'))
            shutil.copytree(ROOT / 'netlabs/common', root / 'netlabs/common',
                            ignore=shutil.ignore_patterns('__pycache__'))
            process = subprocess.run([sys.executable, str(target / 'driver.py'), '--help'],
                                     capture_output=True, text=True)
            self.assertEqual(process.returncode, 0, process.stderr)
            self.assertIn('--artifacts', process.stdout)

    def test_matching_cisco_named_config_and_oe_direct_are_targeted(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = sha_driver.ShaLab(CASE / 'topology.yml', tmp, SCENARIO)
            config = 'router eigrp SHA256TEST\nauthentication mode hmac-sha-256 0 ' + PASS
            def oe_cli(_):
                return 'router eigrp OpenEIGRP\n' + config
            with mock.patch.object(lab, 'oe_config') as oe, \
                 mock.patch.object(lab, 'ce_config') as ce, \
                 mock.patch.object(lab, 'oe_cli', side_effect=oe_cli), \
                 mock.patch.object(lab, 'ce_cli', return_value=config):
                lab.configure_direct()
            self.assertIn('authentication mode hmac-sha-256 0 ' + PASS, oe.call_args.args[0])
            self.assertIn('af-interface GigabitEthernet2', ce.call_args_list[0].args[0])
            self.assertIn('router eigrp SHA256TEST', ce.call_args_list[0].args[0])
            self.assertNotIn('authentication key-chain', ' '.join(oe.call_args.args[0]))
            self.assertNotIn('authentication key-chain', ' '.join(ce.call_args_list[0].args[0]))

    def test_mismatch_changes_only_cisco_direct_password(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = sha_driver.ShaLab(CASE / 'topology.yml', tmp, SCENARIO)
            value = SCENARIO['mismatch_password']
            with mock.patch.object(lab, 'ce_config') as ce, \
                 mock.patch.object(lab, 'ce_cli', return_value=(
                     'authentication mode hmac-sha-256 0 ' + value)), \
                 mock.patch.object(lab, 'oe_config') as oe:
                lab.cisco_password_set(value)
            self.assertIn('authentication mode hmac-sha-256 0 ' + value,
                          ce.call_args.args[0])
            oe.assert_not_called()

    def test_sha256_full_hmac_matches_exact_bytes_for_zero_auth_sequence(self):
        packet = make_packet(source=B, opcode=5, crypto=0, key_id=0,
                             post=struct.pack('!HH6sH', 1, 12, bytes(6), 15))
        obj = sha.examine(packet, B, '224.0.0.10', 1, 1, PASS)
        self.assertTrue(obj['checksum_ok'])
        self.assertEqual(obj['auth']['tlv_length'], 56)
        self.assertEqual(obj['auth']['digest_length'], 32)
        self.assertEqual(obj['auth']['key_id'], 0)
        self.assertEqual(obj['auth']['auth_sequence'], 0)
        self.assertIn('open-text/zero-checksum/full', obj['auth']['matches'])
        self.assertEqual(bytes.fromhex(obj['auth']['hmac_input_zeroed_hex'])[2:4], b'\0\0')
        self.assertEqual(bytes.fromhex(obj['auth']['hmac_input_zeroed_hex'])[44:76], bytes(32))

    def test_source_ip_and_post_auth_tlvs_are_in_digest_scope(self):
        parameter = struct.pack('!HH6sH', 1, 12, bytes(6), 15)
        packet = make_packet(source=B, post=parameter)
        self.assertIn('open-text/zero-checksum/full',
                      sha.examine(packet, B, '224.0.0.10', 0, 1, PASS)['auth']['matches'])
        self.assertNotIn('open-text/zero-checksum/full',
                         sha.examine(packet, A, '224.0.0.10', 0, 1, PASS)['auth']['matches'])
        altered = bytearray(packet)
        altered[-1] ^= 1
        obj = sha.examine(altered, B, '224.0.0.10', 0, 1, PASS)
        self.assertFalse(obj['checksum_ok'])
        self.assertFalse(obj['auth']['matches'])

    def test_alternate_header_only_digest_detected_without_false_full_match(self):
        packet = make_packet(source=B, scope='header-auth',
                             post=struct.pack('!HH6sH', 1, 12, bytes(6), 15))
        obj = sha.examine(packet, B, '224.0.0.10', 0, 1, PASS)
        self.assertIn('open-text/zero-checksum/header-auth', obj['auth']['matches'])
        self.assertNotIn('open-text/zero-checksum/full', obj['auth']['matches'])

    def test_wrong_password_does_not_match_cisco_test_digest(self):
        packet = make_packet(source=B)
        obj = sha.examine(packet, B, '224.0.0.10', 0, 1, 'different-key')
        self.assertFalse(obj['auth']['matches'])

    def test_header_only_ack_is_not_labeled_as_authenticated(self):
        packet = make_packet(source=B, dest=A, opcode=5, ack=123,
                             with_auth=False)
        obj = sha.examine(packet, B, A, 0, 1, PASS)
        self.assertIsNone(obj['auth'])
        self.assertTrue(obj['checksum_ok'])
        self.assertEqual(obj['ack'], 123)

    def test_pcap_parser_reads_real_bytes_and_distinguishes_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            pcap = Path(tmp) / 'test.pcap'
            write_pcap(pcap, [(10, A, '224.0.0.10', make_packet(source=A)),
                              (12, B, '224.0.0.10', make_packet(source=B,
                                  crypto=0xffffffff, key_id=27)),
                              (13, B, A, make_packet(source=B, dest=A,
                                  ack=77, with_auth=False))])
            data = sha.analyze(pcap, PASS)
            self.assertEqual(len(data['packets']), 3)
            self.assertEqual(data['sources'][B]['key_ids'], {'27': 1})
            self.assertEqual(data['sources'][B]['auth_sequences'], {'4294967295': 1})
            self.assertEqual(data['sources'][B]['auth_tlvs'], 1)
            self.assertEqual(data['sources'][B]['packets'], 2)
            self.assertEqual(data['sources'][B]['bad_checksum'], 0)

    def test_bad_length_and_truncated_pcap_rejected(self):
        packet = bytearray(make_packet())
        packet[22:24] = b'\0\3'
        with self.assertRaisesRegex(ValueError, 'invalid TLV length'):
            sha.examine(packet, A, '224.0.0.10', 0, 1, PASS)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'bad.pcap'
            path.write_bytes(b'\xd4\xc3\xb2\xa1' + bytes(20) + bytes(5))
            with self.assertRaises(ValueError):
                sha.analyze(path, PASS)

    def test_route_and_init_wire_gates_require_bidirectional_ack(self):
        events, routes = exchange()
        summary = sha_driver.verify_wire(events, routes, SCENARIO, PHASES, 'recover')
        self.assertEqual(summary['oe']['routes'], 1)
        self.assertEqual(summary['ce']['recovered_hello'], 2)
        for p in events:
            if p['source'] == B and p['ack'] == 11:
                p['source'] = A
        with self.assertRaisesRegex(AssertionError, 'oe missing INIT UPDATE/ACK'):
            sha_driver.verify_wire(events, routes, SCENARIO, PHASES)

    def test_route_ack_cannot_be_reused_before_route_phase(self):
        events, routes = exchange()
        events = [e for e in events if e['ack'] != 13]
        events.append(event('ce', 'HELLO', 20, ack=13, auth=False, dest=A))
        with self.assertRaisesRegex(AssertionError, 'oe missing authenticated route'):
            sha_driver.verify_wire(events, routes, SCENARIO, PHASES, 'route')

    def test_route_must_be_present_in_actual_decoded_update(self):
        events, routes = exchange()
        routes[0]['tlvs'] = [{'prefixes': ['192.0.2.1/32']}]
        with self.assertRaisesRegex(AssertionError, 'oe missing authenticated route'):
            sha_driver.verify_wire(events, routes, SCENARIO, PHASES, 'route')

    def test_mismatch_and_recovery_need_distinct_phase_hellos(self):
        events, routes = exchange()
        events = [e for e in events if not (e['source'] == B and
                  60 <= e['timestamp'] < 90)]
        with self.assertRaisesRegex(AssertionError, 'ce missing SHA256 traffic during mismatch'):
            sha_driver.verify_wire(events, routes, SCENARIO, PHASES, 'mismatch')
        events, routes = exchange()
        events = [e for e in events if not (e['source'] == A and e['timestamp'] >= 90)]
        with self.assertRaisesRegex(AssertionError, 'oe missing two post-recovery'):
            sha_driver.verify_wire(events, routes, SCENARIO, PHASES, 'recover')

    def test_digest_evidence_requires_common_cisco_hello_init_update_candidate(self):
        events, _ = exchange()
        _, routes = exchange()
        result = sha_driver.digest_evidence({'packets': events}, routes, SCENARIO, PHASES)
        self.assertEqual(result['matching_hypotheses'], ['open-text/zero-checksum/full'])
        self.assertIn('0', result['auth_sequences'])
        for e in events:
            if e['source'] == B and e['opcode'] == 'UPDATE' and e['timestamp'] == 40:
                e['auth']['matches'] = ['password-only/zero-checksum/full']
        with self.assertRaisesRegex(AssertionError, 'no single HMAC'):
            sha_driver.digest_evidence({'packets': events}, routes, SCENARIO, PHASES)

    def test_execute_reports_real_objectives_and_inconclusive_digest(self):
        # Exercise the complete diagnostic driver control flow without Docker,
        # IOS, or claiming that synthetic packets are Cisco packet evidence.
        for valid_digest in (True, False):
            with self.subTest(valid_digest=valid_digest), tempfile.TemporaryDirectory() as tmp:
                lab = sha_driver.ShaLab(CASE / 'topology.yml', tmp, SCENARIO)
                packets, route_events = exchange()
                if not valid_digest:
                    for packet in packets:
                        if packet['source'] == B and packet['timestamp'] == 40:
                            packet['auth']['matches'] = []
                data = {'packets': packets, 'sources': {A: {}, B: {}}}
                report = {'objectives': {}}
                with mock.patch.object(lab, 'deploy', return_value='openeigrp:test'), \
                     mock.patch.object(lab, 'ce_cli', return_value=(
                         'Cisco IOS XE Software, Version 17.03.06')), \
                     mock.patch.object(lab, 'snapshot'), \
                     mock.patch.object(lab, 'configure_direct'), \
                     mock.patch.object(lab, 'stable_neighbors'), \
                     mock.patch.object(lab, 'route_add'), \
                     mock.patch.object(lab, 'remote_routes'), \
                     mock.patch.object(lab, 'cisco_password_set'), \
                     mock.patch.object(lab, 'has_neighbors'), \
                     mock.patch.object(lab, 'collect_logs'), \
                     mock.patch.object(sha_driver.capture, 'start'), \
                     mock.patch.object(sha_driver.capture, 'stop'), \
                     mock.patch.object(sha_driver.sha256_wire, 'analyze',
                                       return_value=data), \
                     mock.patch.object(sha_driver.wire, 'read_pcap',
                                       return_value=(route_events, [])), \
                     mock.patch.object(sha_driver.time, 'sleep'), \
                     mock.patch.object(sha_driver.time, 'time',
                                       side_effect=[0, 30, 60, 90, 130]):
                    passed = sha_driver.execute(lab, report, SCENARIO)
                self.assertEqual(passed, valid_digest)
                self.assertEqual(report['objectives']['SHA-01']['status'], 'PASS')
                self.assertEqual(report['objectives']['SHA-02']['status'], 'PASS')
                self.assertEqual(report['objectives']['SHA-03']['status'], 'PASS')
                sha04 = report['objectives']['SHA-04']
                self.assertEqual(sha04['status'], 'PASS' if valid_digest else 'FAIL')
                if not valid_digest:
                    self.assertEqual(sha04['assessment'], 'INCONCLUSIVE')
                self.assertTrue((Path(tmp) / 'sha256-packets.json').is_file())

    def test_probe_keeps_dedicated_origin_and_cisco_route_distinct(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = sha_driver.ShaLab(CASE / 'topology.yml', tmp, SCENARIO)
            with mock.patch.object(sha_driver, 'command') as shell, \
                 mock.patch.object(lab, 'oe_config') as oe, \
                 mock.patch.object(lab, 'ce_config') as ce, \
                 mock.patch.object(lab, 'wait'):
                lab.route_add('oe')
                lab.route_add('ce')
            self.assertEqual(shell.call_count, 4)
            self.assertIn('198.18.253.1/32', shell.call_args.args[0])
            self.assertIn('passive-interface', oe.call_args.args[0])
            self.assertIn('198.19.253.2', ' '.join(ce.call_args.args[0]))

    def test_incomplete_cisco_digest_preserves_hello_and_init_evidence(self):
        events, routes = exchange()
        phases = {'auth': 0, 'end': 30}
        data = {'packets': events}
        evidence = sha_driver.digest_observations(data, routes, SCENARIO, phases)
        self.assertEqual(evidence['packet_counts']['hello'], 3)
        self.assertEqual(evidence['packet_counts']['init'], 1)
        self.assertEqual(evidence['packet_counts']['route_update'], 0)
        self.assertEqual(evidence['missing_packet_types'], ['route_update'])
        self.assertEqual(evidence['matching_hypotheses_observed'],
                         ['open-text/zero-checksum/full'])
        with self.assertRaisesRegex(AssertionError,
                                    'Cisco packet classes not captured: route_update'):
            sha_driver.digest_evidence(data, routes, SCENARIO, phases)

    def test_no_adjacency_reports_blocked_phases_and_preserves_cisco_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = sha_driver.ShaLab(CASE / 'topology.yml', tmp, SCENARIO)
            packets, routes = exchange()
            data = {'packets': packets, 'sources': {A: {}, B: {}}}
            report = {'objectives': {}}
            with mock.patch.object(lab, 'deploy', return_value='openeigrp:test'), \
                 mock.patch.object(lab, 'ce_cli', return_value=(
                     'Cisco IOS XE Software, Version 17.03.06')), \
                 mock.patch.object(lab, 'snapshot'), \
                 mock.patch.object(lab, 'configure_direct'), \
                 mock.patch.object(lab, 'stable_neighbors',
                                   side_effect=RuntimeError('no OE neighbors')), \
                 mock.patch.object(lab, 'collect_logs'), \
                 mock.patch.object(sha_driver.capture, 'start'), \
                 mock.patch.object(sha_driver.capture, 'stop'), \
                 mock.patch.object(sha_driver.sha256_wire, 'analyze', return_value=data), \
                 mock.patch.object(sha_driver.wire, 'read_pcap', return_value=(routes, [])), \
                 mock.patch.object(sha_driver.time, 'time', side_effect=[0, 30]):
                passed = sha_driver.execute(lab, report, SCENARIO)
            self.assertFalse(passed)
            self.assertEqual([report['objectives'][key]['status']
                              for key in sha_driver.CASES],
                             ['FAIL', 'BLOCKED', 'BLOCKED', 'BLOCKED'])
            self.assertIn('route phase not reached',
                          report['objectives']['SHA-01']['reason'])
            self.assertIn('route_update', report['objectives']['SHA-04']['reason'])
            self.assertEqual(report['digest']['packet_counts']['hello'], 3)
            self.assertEqual(report['digest']['packet_counts']['init'], 1)
            self.assertEqual(report['digest']['matching_hypotheses_observed'],
                             ['open-text/zero-checksum/full'])

    def test_snapshot_collects_supported_oe_traffic_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = sha_driver.ShaLab(CASE / 'topology.yml', tmp, SCENARIO)
            with mock.patch.object(lab, 'oe_cli', return_value='data') as oe, \
                 mock.patch.object(lab, 'ce_cli', return_value='data'):
                lab.snapshot('test')
            calls = [c.args[0] for c in oe.call_args_list]
            self.assertIn('show eigrp address-family ipv4 4473 traffic', calls)
            self.assertNotIn('show eigrp', calls)


if __name__ == '__main__':
    unittest.main()
