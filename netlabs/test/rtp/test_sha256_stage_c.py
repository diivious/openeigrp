#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Offline executable PCAP and decision-gate tests for Cisco SHA256 Stage C.

These tests do not execute IOS. Live wire-profile conclusions require StormTrooper.
"""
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
CASE = ROOT / 'netlabs/test/rtp/2R-sha256-cisco-stage-c'
SPEC = yaml.safe_load((CASE / 'scenario.yaml').read_text())
TOPOLOGY = yaml.safe_load((CASE / 'topology.yml').read_text())
sys.path.insert(0, str(CASE))
sys.path.insert(0, str(ROOT / 'netlabs/common'))
import sha256_stage_c_wire as sha
module = importlib.util.spec_from_file_location('oe05_stage_c_driver', CASE / 'driver.py')
driver = importlib.util.module_from_spec(module)
module.loader.exec_module(driver)

CISCO = SPEC['nodes']['ce']['ipv4']
OE = SPEC['nodes']['oe']['ipv4']
CISCO6 = 'fe80::2'
OE6 = 'fe80::1'


def eigrp_packet(source, password, *, auth_type=3, key_id=0, seq=0,
                 opcode=5, post=b'', expanded=False, uppercase=False):
    header = struct.pack('!BBHIIIHH', 2, opcode, 0, 0, seq, 0, 0, 4473)
    if auth_type == 3:
        auth = struct.pack('!HHHHII', 2, 56, 3, 32, key_id, 0) + bytes(8) + bytes(32)
    elif auth_type == 2:
        auth = struct.pack('!HHHHII', 2, 40, 2, 16, key_id, 0) + bytes(8) + bytes(16)
    else:
        auth = b''
    packet = bytearray(header + auth + post)
    if auth_type == 3:
        ip = ipaddress.ip_address(source)
        source_text = (ip.exploded if expanded else str(ip))
        source_text = (source_text.upper() if uppercase else source_text).encode('ascii')
        key = b'\n' + password.encode() + source_text
        packet[44:76] = hmac.new(key, packet, hashlib.sha256).digest()
    packet[2:4] = struct.pack('!H', sha.checksum(packet))
    return bytes(packet)


def ethernet_frame(source, dest, eigrp):
    src, dst = ipaddress.ip_address(source), ipaddress.ip_address(dest)
    if src.version == 4:
        ip = bytearray(20)
        ip[0] = 0x45
        ip[2:4] = struct.pack('!H', 20 + len(eigrp))
        ip[8], ip[9] = 1, 88
        ip[12:16], ip[16:20] = src.packed, dst.packed
        ip[10:12] = struct.pack('!H', sha.checksum(ip))
        ethertype = b'\x08\x00'
    else:
        ip = bytearray(40)
        ip[0] = 0x60
        ip[4:6] = struct.pack('!H', len(eigrp))
        ip[6], ip[7] = 88, 1
        ip[8:24], ip[24:40] = src.packed, dst.packed
        ethertype = b'\x86\xdd'
    return bytes(12) + ethertype + bytes(ip) + eigrp


def pcap_write(path, records):
    with Path(path).open('wb') as stream:
        stream.write(b'\xd4\xc3\xb2\xa1' + struct.pack('<HHiIII', 2, 4, 0, 0, 65535, 1))
        for timestamp, src, dst, pkt in records:
            frame = ethernet_frame(src, dst, pkt)
            stream.write(struct.pack('<IIII', timestamp, 0, len(frame), len(frame)))
            stream.write(frame)


def sample():
    windows = {}
    records = []
    phases = ('baseline', 'sha05', 'sha06', 'sha07-before',
              'sha07-after', 'sha08', 'sha09')
    for i, phase in enumerate(phases):
        start = 100 + i * 40
        windows[phase] = {'begin': start, 'settled': start + 1, 'end': start + 30}
        for step in (5, 10, 15):
            source = CISCO6 if phase == 'sha09' else CISCO
            dest = 'ff02::a' if phase == 'sha09' else '224.0.0.10'
            password = SPEC['password'] if phase in ('baseline', 'sha05', 'sha09') \
                else SPEC['keys'][17]
            records.append((start + step, source, dest,
                            eigrp_packet(source, password, key_id=0 if phase in
                                         ('baseline', 'sha05', 'sha09') else 17)))
    return windows, records


class StageCTests(unittest.TestCase):
    def test_validate_requires_capture_before_auth(self):
        driver.validate(SPEC, TOPOLOGY)
        bad = copy.deepcopy(TOPOLOGY)
        bad['module'] = ['eigrp']
        with self.assertRaisesRegex(AssertionError, 'underlay only'):
            driver.validate(SPEC, bad)
        bad = copy.deepcopy(TOPOLOGY)
        bad['links'][0]['oe']['ipv6'] = '2001:db8:bad::1/64'
        with self.assertRaisesRegex(AssertionError, 'IPv6 transit'):
            driver.validate(SPEC, bad)

    def test_remote_stage_contains_only_staged_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / 'netlabs/test/rtp/2R-sha256-cisco-stage-c'
            shutil.copytree(CASE, dst, ignore=shutil.ignore_patterns('__pycache__'))
            shutil.copytree(ROOT / 'netlabs/common', Path(tmp) / 'netlabs/common',
                            ignore=shutil.ignore_patterns('__pycache__'))
            proc = subprocess.run([sys.executable, str(dst / 'driver.py'), '--help'],
                                  capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_independent_phase_and_password_hmac_matches(self):
        windows, records = sample()
        with tempfile.TemporaryDirectory() as tmp:
            name = Path(tmp) / 'sha256.pcap'
            pcap_write(name, records)
            parsed = driver.analyze(name, windows, SPEC, CISCO6)
        self.assertEqual(len(parsed['packets']), 21)
        for phase, profile in parsed['phases'].items():
            self.assertEqual(profile['packets'], 3, phase)
            self.assertEqual(profile['packets_with_sha256'], 3, phase)
            self.assertEqual(profile['packets_with_valid_checksum'], 3, phase)
            expected = 'direct' if phase in ('baseline', 'sha05', 'sha09') else 'key17'
            self.assertTrue(any(m['secret'] == expected and m['count'] == 3
                                for m in profile['hmac_matches']), phase)
            self.assertEqual(profile['key_ids']['0' if expected == 'direct' else '17'], 3)

    def test_ipv6_expanded_source_is_a_separate_candidate(self):
        packet = eigrp_packet(CISCO6, SPEC['password'], expanded=True)
        parsed = sha.examine(packet, CISCO6, 'ff02::a', 1, 1, SPEC['password'])
        self.assertIn('open-text-expanded-ipv6/zero-checksum/full', parsed['auth']['matches'])
        self.assertTrue(parsed['checksum_ok'])

    def test_wrong_password_never_matches(self):
        packet = eigrp_packet(CISCO, SPEC['password'])
        parsed = sha.examine(packet, CISCO, '224.0.0.10', 1, 1, SPEC['keys'][17])
        self.assertFalse(parsed['auth']['matches'])

    def test_no_support_is_not_inferred_from_direct_adjacency(self):
        prof = {'packets': 3, 'auth_tlvs': 3, 'packets_with_sha256': 3,
                'auth_types': {'3': 3}, 'hmac_matches': [
                    {'secret': 'direct', 'profile': 'open-text/zero-checksum/full',
                     'count': 3}]}
        self.assertEqual(driver.classify_keychain(prof, direct_retained=True,
                         keychain_retained=True), 'DIRECT_PASSWORD_WIRE')
        self.assertEqual(driver.classify_keychain(prof, direct_retained=False,
                         keychain_retained=True), 'INCONCLUSIVE_DIRECT_REMAINS_ACTIVE')
        self.assertEqual(driver.classify_keychain(prof, direct_retained=True,
                         keychain_retained=False), 'KEYCHAIN_NOT_RETAINED')

    def test_md5_keychain_packet_does_not_count_as_sha256(self):
        prof = {'packets': 3, 'auth_tlvs': 3, 'packets_with_sha256': 0,
                'auth_types': {'2': 3}, 'hmac_matches': []}
        self.assertEqual(driver.classify_keychain(prof, direct_retained=False,
                         keychain_retained=True), 'MD5_KEYCHAIN_WIRE')

    def test_keychain_sha256_candidate_does_not_prove_receive_selection(self):
        prof = {'packets': 3, 'auth_tlvs': 3, 'packets_with_sha256': 3,
                'auth_types': {'3': 3}, 'hmac_matches': [
                    {'secret': 'key17', 'profile': 'open-text/zero-checksum/full',
                     'count': 3}]}
        self.assertEqual(driver.classify_keychain(prof, direct_retained=False,
                         keychain_retained=True), 'SHA256_KEYCHAIN_KEY_CANDIDATE')

    def test_cli_rejection_is_reported_and_does_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = driver.StageCLab(CASE / 'topology.yml', tmp, SPEC)
            with mock.patch.object(lab, 'ce_config', side_effect=RuntimeError('invalid input')):
                self.assertFalse(lab.try_ce('sha05-keychain-attach', ['authentication key-chain OE05SHA']))
            out = json.loads((Path(tmp) / 'cisco-config-attempts.json').read_text())
            self.assertFalse(out['sha05-keychain-attach']['accepted_by_cli'])
            self.assertIn('invalid input', out['sha05-keychain-attach']['error'])

    def test_ipv6_success_requires_routes_and_actual_hmac(self):
        windows, records = sample()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pcap_write(root / 'sha256.pcap', records)
            analysis = driver.analyze(root / 'sha256.pcap', windows, SPEC, CISCO6)
            lab = driver.StageCLab(CASE / 'topology.yml', root, SPEC)
            lab.attempts = {f'sha07-{name}': {'accepted_by_cli': True}
                            for name in ('add-key18', 'expire-send17')}
            lab.attempts['sha08-expire-accept18'] = {'accepted_by_cli': True}
            for phase in ('sha05', 'sha06'):
                (root / (phase + '-after-config-ce-config.log')).write_text(
                    'authentication key-chain OE05SHA\n' +
                    ('authentication mode hmac-sha-256 0 LabSHA256Secret\n'
                     if phase == 'sha05' else ''))
            report = {'objectives': {}, 'ipv6_routes': {'oe': ['2001:db8:4473:ff::2/128'],
                                                       'ce': ['2001:db8:4473:ff::1/128']}}
            driver.assess(report, lab, analysis, windows)
            self.assertEqual(report['objectives']['SHA-05']['status'], 'PASS')
            self.assertEqual(report['objectives']['SHA-09']['status'], 'PASS')
            self.assertEqual(report['objectives']['SHA-07']['status'], 'BLOCKED')
            report.pop('ipv6_routes')
            driver.assess(report, lab, analysis, windows)
            self.assertEqual(report['objectives']['SHA-09']['status'], 'FAIL')

    def test_control_hmac_mismatch_blocks_all_stage_c_claims(self):
        windows, records = sample()
        records[0] = (records[0][0], CISCO, '224.0.0.10',
                      eigrp_packet(CISCO, 'wrong'))
        records[1] = (records[1][0], CISCO, '224.0.0.10',
                      eigrp_packet(CISCO, 'wrong'))
        records[2] = (records[2][0], CISCO, '224.0.0.10',
                      eigrp_packet(CISCO, 'wrong'))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pcap_write(root / 'sha256.pcap', records)
            analysis = driver.analyze(root / 'sha256.pcap', windows, SPEC, CISCO6)
            report = {'objectives': {}}
            lab = driver.StageCLab(CASE / 'topology.yml', root, SPEC)
            driver.assess(report, lab, analysis, windows)
        self.assertEqual([report['objectives'][case]['status']
                          for case in driver.CASES], ['BLOCKED'] * 5)

    def test_execute_collects_all_evidence_with_md5_only_keychain(self):
        windows, records = sample()
        # A hypothetical IOS result: SHA256 with direct password, but only
        # MD5 after removing the direct password. No claim about real IOS.
        records = [
            (timepoint, source, dest,
             eigrp_packet(source, 'unused', auth_type=2, key_id=17)
             if 180 <= timepoint < 340 else packet)
            for timepoint, source, dest, packet in records]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pcap_write(root / 'cisco-sha256-stage-c.pcap', records)
            lab = driver.StageCLab(CASE / 'topology.yml', root, SPEC)
            for phase in ('sha05', 'sha06'):
                (root / (phase + '-after-config-ce-config.log')).write_text(
                    'authentication key-chain OE05SHA\n' +
                    ('authentication mode hmac-sha-256 0 LabSHA256Secret\n'
                     if phase == 'sha05' else ''))
            def phase_stub(phases, name, action=None, family='ipv4'):
                phases[name] = windows[name]
            def ipv6_routes():
                return {'oe': ['2001:db8:4473:ff::2/128'],
                        'ce': ['2001:db8:4473:ff::1/128']}
            report = {'objectives': {}}
            with mock.patch.object(lab, 'deploy', return_value='openeigrp:mock'), \
                 mock.patch.object(lab, 'ce_cli', return_value='Cisco IOS XE 17.03.06'), \
                 mock.patch.object(lab, 'snapshot'), \
                 mock.patch.object(lab, 'direct_ipv4'), \
                 mock.patch.object(lab, 'direct_ipv6'), \
                 mock.patch.object(lab, 'phase', side_effect=phase_stub), \
                 mock.patch.object(lab, 'ipv6_ready', side_effect=ipv6_routes), \
                 mock.patch.object(lab, 'peer_address', side_effect=lambda role, family: CISCO6 if role == 'oe' else OE6), \
                 mock.patch.object(lab, 'collect'), \
                 mock.patch.object(driver.capture, 'start'), \
                 mock.patch.object(driver.capture, 'stop'), \
                 mock.patch.object(driver.time, 'sleep'), \
                 mock.patch.object(driver.time, 'time', side_effect=[340, 341, 370]):
                passed = driver.execute(lab, report, SPEC)
            self.assertFalse(passed)
            self.assertEqual([report['objectives'][case]['status']
                              for case in driver.CASES],
                             ['PASS', 'PASS', 'BLOCKED', 'BLOCKED', 'PASS'])
            self.assertEqual(report['objectives']['SHA-06']['finding'],
                             'MD5_KEYCHAIN_WIRE')
            self.assertEqual(report['objectives']['SHA-07']['finding'],
                             'SHA256_MODE_NOT_RETAINED')
            self.assertTrue((root / 'sha256-stage-c-wire.json').is_file())
            self.assertTrue((root / 'ipv6-sources.log').is_file())

    def test_late_sha256_keychain_candidate_blocks_receive_claims(self):
        windows, records = sample()  # SHA-06/07/08 use SHA256 key 17
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pcap_write(root / 'sha256.pcap', records)
            analysis = driver.analyze(root / 'sha256.pcap', windows, SPEC, CISCO6)
            lab = driver.StageCLab(CASE / 'topology.yml', root, SPEC)
            for name in ('sha05', 'sha06'):
                (root / (name + '-after-config-ce-config.log')).write_text(
                    'authentication key-chain OE05SHA\n' +
                    ('authentication mode hmac-sha-256 0 LabSHA256Secret\n'
                     if name == 'sha05' else ''))
            report = {'objectives': {}, 'ipv6_routes': {'oe': ['2001:db8:4473:ff::2/128'],
                                                       'ce': ['2001:db8:4473:ff::1/128']}}
            driver.assess(report, lab, analysis, windows)
        self.assertEqual(report['objectives']['SHA-07']['status'], 'BLOCKED')
        self.assertEqual(report['objectives']['SHA-08']['status'], 'BLOCKED')
        self.assertIn('POTENTIAL_SHA256_KEYCHAIN_PROFILE', report['keychain_classification'])

    def test_probe_excludes_header_only_ack(self):
        packet = eigrp_packet(CISCO, SPEC['password'], auth_type=0)
        header = bytearray(packet)
        header[12:16] = struct.pack('!I', 9)
        header[2:4] = b'\0\0'
        header[2:4] = struct.pack('!H', sha.checksum(header))
        event = sha.examine(header, CISCO, OE, 1, 1, SPEC['password'])
        self.assertEqual(driver.observed_profile([event])['packets'], 0)


    def test_rollover_restores_sha256_before_key_lifetime_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = driver.StageCLab(CASE / 'topology.yml', tmp, SPEC)
            calls = []
            with mock.patch.object(lab, 'try_ce', side_effect=lambda name, cmds:
                                   calls.append((name, cmds)) or True), \
                 mock.patch.object(lab, 'config'):
                lab.rollover()
            self.assertEqual(calls[0][0], 'sha07-restore-sha256-mode')
            self.assertIn('authentication mode hmac-sha-256 0 LabSHA256Secret',
                          calls[0][1])
            self.assertTrue(any(name == 'sha07-lifetime-key18' for name, _ in calls))

    def test_ipv6_both_directions_reveal_uppercase_source_mismatch(self):
        windows, records = sample()
        records = [(when, src, dst,
                    eigrp_packet(src, SPEC['password'], uppercase=True)
                    if src == CISCO6 else pkt)
                   for when, src, dst, pkt in records]
        for when in (345, 350, 355):
            records.append((when, OE6, 'ff02::a',
                            eigrp_packet(OE6, SPEC['password'])))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pcap_write(root / 'sha256.pcap', records)
            analysis = driver.analyze(root / 'sha256.pcap', windows, SPEC, CISCO6, OE6)
            lab = driver.StageCLab(CASE / 'topology.yml', root, SPEC)
            for phase in ('sha05', 'sha06'):
                (root / (phase + '-after-config-ce-config.log')).write_text(
                    'authentication key-chain OE05SHA\n' +
                    ('authentication mode hmac-sha-256 0 LabSHA256Secret\n'
                     if phase == 'sha05' else ''))
            report = {'objectives': {}}
            driver.assess(report, lab, analysis, windows)
        self.assertTrue(any('uppercase-ipv6' in m['profile'] for m in
                            analysis['phases']['sha09']['hmac_matches']))
        self.assertTrue(any(m['profile'] == 'open-text/zero-checksum/full' for m in
                            analysis['openeigrp_ipv6_wire']['hmac_matches']))
        self.assertEqual(report['objectives']['SHA-09']['status'], 'FAIL')
        self.assertEqual(report['objectives']['SHA-09']['finding'],
                         'IPV6_SOURCE_TEXT_CASE_MISMATCH')
        self.assertEqual(report['ipv6_hmac_sources'],
                         {'cisco': CISCO6, 'openeigrp': OE6})

    def test_key_lifetime_requires_both_retained_auth_settings(self):
        windows, records = sample()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pcap_write(root / 'sha256.pcap', records)
            analysis = driver.analyze(root / 'sha256.pcap', windows, SPEC, CISCO6)
            lab = driver.StageCLab(CASE / 'topology.yml', root, SPEC)
            for phase in ('sha05', 'sha06'):
                (root / (phase + '-after-config-ce-config.log')).write_text(
                    'authentication key-chain OE05SHA\n' +
                    ('authentication mode hmac-sha-256 0 LabSHA256Secret\n'
                     if phase == 'sha05' else ''))
            report = {'objectives': {}}
            driver.assess(report, lab, analysis, windows)
            self.assertEqual(report['objectives']['SHA-07']['finding'],
                             'SHA256_MODE_NOT_RETAINED')
            for name in ('sha07-before', 'sha07-after', 'sha08'):
                snapshot = 'sha08-after-config' if name == 'sha08' else name + '-config'
                (root / (snapshot + '-ce-config.log')).write_text(
                    'authentication mode hmac-sha-256 0 LabSHA256Secret\n'
                    'authentication key-chain OE05SHA\n')
            driver.assess(report, lab, analysis, windows)
            self.assertEqual(report['objectives']['SHA-07']['finding'],
                             'NEEDS_CISCO_SHA256_KEYCHAIN_RECEIVE_PEER')
            self.assertEqual(report['objectives']['SHA-07']['transmitted_key_ids'],
                             {'sha07-before': {'17': 3}, 'sha07-after': {'17': 3}})
            self.assertEqual(report['objectives']['SHA-08']['transmitted_key_ids'],
                             {'sha08': {'17': 3}})

    def test_sha08_uses_post_change_cisco_config_snapshot(self):
        windows, records = sample()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pcap_write(root / 'sha256.pcap', records)
            analysis = driver.analyze(root / 'sha256.pcap', windows, SPEC, CISCO6)
            lab = driver.StageCLab(CASE / 'topology.yml', root, SPEC)
            for phase in ('sha05-after', 'sha06-after', 'sha07-before',
                          'sha07-after'):
                (root / (phase + '-config-ce-config.log')).write_text(
                    'authentication mode hmac-sha-256 LabSHA256Secret\n'
                    'authentication key-chain OE05SHA\n')
            actual = root / 'sha08-after-config-ce-config.log'
            actual.write_text('authentication mode hmac-sha-256 LabSHA256Secret\n'
                              'authentication key-chain OE05SHA\n')
            report = {'objectives': {}}
            driver.assess(report, lab, analysis, windows)
            self.assertEqual(report['objectives']['SHA-08']['finding'],
                             'NEEDS_CISCO_SHA256_KEYCHAIN_RECEIVE_PEER')
            self.assertEqual(report['objectives']['SHA-08']['transmitted_key_ids'],
                             {'sha08': {'17': 3}})
            # Missing mode must still block the key-lifetime interpretation.
            actual.write_text('authentication key-chain OE05SHA\n')
            driver.assess(report, lab, analysis, windows)
            self.assertEqual(report['objectives']['SHA-08']['finding'],
                             'SHA256_MODE_NOT_RETAINED')

    def test_sha08_snapshot_name_matches_saved_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = driver.StageCLab(CASE / 'topology.yml', tmp, SPEC)
            with mock.patch.object(lab, 'try_ce', return_value=True), \
                 mock.patch.object(lab, 'config') as config:
                lab.invalidate_accept18()
            config.assert_called_once_with('sha08-after-config')

    def test_unauthenticated_lifetime_hellos_do_not_prove_rollover(self):
        windows, records = sample()
        records = [(when, src, dst,
                    eigrp_packet(src, '', auth_type=0) if
                    phase not in ('baseline', 'sha05', 'sha09') else packet)
                   for phase in windows for when, src, dst, packet in records if
                   windows[phase]['settled'] <= when < windows[phase]['end']]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pcap_write(root / 'sha256.pcap', records)
            analysis = driver.analyze(root / 'sha256.pcap', windows, SPEC, CISCO6)
            lab = driver.StageCLab(CASE / 'topology.yml', root, SPEC)
            for name in ('sha05-after', 'sha06-after',
                         'sha07-before', 'sha07-after', 'sha08-after'):
                (root / (name + '-config-ce-config.log')).write_text(
                    'authentication key-chain OE05SHA\n'
                    'authentication mode hmac-sha-256 0 LabSHA256Secret\n')
            report = {'objectives': {}}
            driver.assess(report, lab, analysis, windows)
            self.assertEqual(report['objectives']['SHA-07']['status'], 'BLOCKED')
            self.assertEqual(report['objectives']['SHA-07']['finding'],
                             'NO_SHA256_KEYCHAIN_TRAFFIC')
            self.assertEqual(report['objectives']['SHA-08']['finding'],
                             'NO_SHA256_KEYCHAIN_TRAFFIC')


if __name__ == '__main__':
    unittest.main()
