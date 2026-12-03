#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Offline regressions for SHA-09 diagnostics; does not simulate Cisco acceptance."""
import copy
import importlib.util
import ipaddress
import json
from pathlib import Path
import struct
import sys
import tempfile
from unittest import mock

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
DIR = ROOT / 'netlabs/test/rtp/2R-sha256-cisco-ipv6'
sys.path.insert(0, str(DIR))
loader = importlib.util.spec_from_file_location('oe05_ipv6_diagnostic_driver', DIR / 'driver.py')
driver = importlib.util.module_from_spec(loader)
loader.loader.exec_module(driver)
SPEC = yaml.safe_load((DIR / 'scenario.yaml').read_text())
TOPO = yaml.safe_load((DIR / 'topology.yml').read_text())
FIXTURES = ROOT / 'eigrp/test/packet/fixtures'
CISCO = 'fe80::a8c1:abff:fecf:276a'
OE = 'fe80::afad:1d07:ee05:afc6'
UPPER = 'open-text-uppercase-ipv6/zero-checksum/full'
LOWER = 'open-text/zero-checksum/full'


def pcap_frame(src, dst, packet):
    header = bytearray(40)
    header[0] = 0x60
    header[4:6] = struct.pack('!H', len(packet))
    header[6] = 88
    header[7] = 1
    header[8:24] = ipaddress.ip_address(src).packed
    header[24:40] = ipaddress.ip_address(dst).packed
    return bytes.fromhex('33330000000a00112233445586dd') + bytes(header) + packet


def make_pcap(path, entries):
    with path.open('wb') as stream:
        stream.write(b'\xd4\xc3\xb2\xa1' + struct.pack('<HHiIII', 2, 4, 0, 0, 65535, 1))
        for moment, frame in entries:
            stream.write(struct.pack('<IIII', moment, 0, len(frame), len(frame)))
            stream.write(frame)


def profile(role, *, secret='correct', upper=True, updates=1, acks=1):
    return {'source': CISCO if role == 'ce' else OE, 'hellos': 3,
            'checksum_valid': 3, 'updates': updates, 'init_updates': updates,
            'route_updates': updates, 'rtp_acks': acks,
            'matches': [{'secret': secret, 'profile': UPPER if upper else LOWER, 'count': 3}],
            'key_ids': {'0': 3}, 'sequences': {'0': 3}, 'tlvs': []}


def analysis():
    both = {'ce': profile('ce'), 'oe': profile('oe', upper=False)}
    return {'phases': {'matching': both, 'alternate': {'ce': profile('ce'), 'oe': profile('oe')},
                       'mismatch': {'ce': profile('ce', secret='wrong')}, 'restored': both}}


def states():
    return {'matching': {'peers': True, 'routes': True},
            'mismatch': {'peers': False, 'routes': False},
            'restored': {'peers': True, 'routes': True}}


def test_ipv6_deploy_readiness_precedes_auth_configuration():
    # CSR running-config from the blocked StormTrooper run had the IPv6
    # transit address, but no EIGRP AF. That is intentional at capture start.
    config = ("ipv6 unicast-routing\n"
              "interface GigabitEthernet1\n"
              " ipv6 address FD00:DF:1AB::2/64\n"
              "!\n"
              "interface GigabitEthernet2\n"
              " ipv6 address 2001:DB8:4473:1::2/64\n"
              "!\n")
    lab = object.__new__(driver.IPv6Lab)
    def wait(reader, predicate, seconds):
        assert seconds == 45
        assert predicate(reader())
    with mock.patch.object(lab, 'ce_cli', return_value=config) as cli, \
         mock.patch.object(lab, 'wait', side_effect=wait) as waited:
        lab._wait_ce(45)
    cli.assert_called_once_with('show running-config')
    waited.assert_called_once()


@pytest.mark.parametrize('config', [
    'interface GigabitEthernet2\n ipv6 address 2001:DB8:4473:1::2/64\n!\n',
    'ipv6 unicast-routing\ninterface GigabitEthernet2\n!\n',
    ('ipv6 unicast-routing\ninterface GigabitEthernet1\n'
     ' ipv6 address 2001:DB8:4473:1::2/64\n!\n'
     'interface GigabitEthernet2\n!\n'),
])
def test_ipv6_deploy_readiness_rejects_missing_transit_prerequisites(config):
    lab = object.__new__(driver.IPv6Lab)
    def wait(reader, predicate, seconds):
        assert not predicate(reader())
    with mock.patch.object(lab, 'ce_cli', return_value=config), \
         mock.patch.object(lab, 'wait', side_effect=wait):
        lab._wait_ce(45)


def test_scenario_contract():
    driver.validate(SPEC, TOPO)
    assert SPEC['name'].startswith('2R-')
    assert SPEC['alternate_cisco_linklocal'].upper() == 'FE80::12:ABCD'


@pytest.mark.parametrize('field,value', [
    ('password', 'LabWrongSHA256Secret'),
    ('asn', 4474),
    ('alternate_cisco_linklocal', 'FE80::99'),
    ('probe_seconds', 1),
    ('objectives', ['SHA-09-WIRE']),
])
def test_invalid_inputs_rejected(field, value):
    bad = copy.deepcopy(SPEC)
    bad[field] = value
    with pytest.raises(ValueError):
        driver.validate(bad, TOPO)


def test_actual_captured_hellos_reconstruct_via_pcap_parser(tmp_path):
    ce = (FIXTURES / 'cisco-sha256-ipv6-hello.bin').read_bytes()
    oe = (FIXTURES / 'openeigrp-sha256-ipv6-hello.bin').read_bytes()
    frames = [(1001, pcap_frame(CISCO, 'ff02::a', ce)),
              (1002, pcap_frame(OE, 'ff02::a', oe)),
              (1003, pcap_frame(CISCO, 'ff02::a', ce)),
              (1004, pcap_frame(OE, 'ff02::a', oe))]
    path = tmp_path / 'capture.pcap'
    make_pcap(path, frames)
    out = driver.analyze(path, {'matching': {'begin': 1000, 'settled': 1000, 'end': 1005}},
                         {'correct': SPEC['password'], 'wrong': SPEC['wrong_password']},
                         {'matching': {'ce': CISCO, 'oe': OE}})
    ce_out, oe_out = out['phases']['matching']['ce'], out['phases']['matching']['oe']
    assert ce_out['hellos'] == oe_out['hellos'] == 2
    assert driver.match(ce_out, 'correct', UPPER)
    assert not driver.match(ce_out, 'correct', LOWER)
    assert driver.match(oe_out, 'correct', LOWER)
    assert not driver.match(oe_out, 'correct', UPPER)
    assert not any(item['secret'] == 'wrong' for item in ce_out['matches'])
    assert ce_out['sequences'] == {'0': 2}
    assert ce_out['checksum_valid'] == oe_out['checksum_valid'] == 2
    assert len(ce_out['tlvs'][0]['hex']) == 112
    assert out['schema'] == 'openeigrp-sha256-ipv6-wire/v1'


def test_no_false_hmac_match_when_source_is_wrong(tmp_path):
    packet = (FIXTURES / 'cisco-sha256-ipv6-hello.bin').read_bytes()
    path = tmp_path / 'capture.pcap'
    make_pcap(path, [(1001, pcap_frame(CISCO, 'ff02::a', packet))])
    out = driver.analyze(path, {'matching': {'begin': 1000, 'settled': 1000, 'end': 1002}},
                         {'correct': SPEC['password']},
                         {'matching': {'ce': 'fe80::abcd', 'oe': OE}})
    assert out['phases']['matching']['ce']['hellos'] == 0


def test_diagnostic_classifies_current_ipv6_mismatch_and_blocks_recovery():
    report = {'objectives': {}}
    state = states()
    state['matching'] = {'peers': False, 'routes': False}
    state['restored'] = {'peers': False, 'routes': False}
    driver.assess(report, analysis(), alternate_applied=False, states=state)
    assert report['objectives']['SHA-09-WIRE']['status'] == 'PASS'
    assert report['objectives']['SHA-09-WIRE']['finding'] == 'CISCO_UPPERCASE_OE_LOWERCASE'
    assert report['objectives']['SHA-09-ALT']['status'] == 'BLOCKED'
    assert report['objectives']['SHA-09-INTEROP']['status'] == 'BLOCKED'


def test_two_address_validation_does_not_claim_receive_compatibility():
    data = analysis()
    data['phases']['alternate']['ce']['source'] = 'fe80::12:abcd'
    report = {'objectives': {}}
    driver.assess(report, data, alternate_applied=True, states={})
    assert report['objectives']['SHA-09-ALT']['status'] == 'PASS'
    assert report['objectives']['SHA-09-INTEROP']['status'] == 'BLOCKED'


def test_wrong_alt_source_not_classified_as_verified():
    report = {'objectives': {}}
    driver.assess(report, analysis(), alternate_applied=True, states={})
    assert report['objectives']['SHA-09-ALT']['status'] == 'FAIL'


def test_hmac_valid_but_missing_ack_does_not_pass_interop():
    data = analysis()
    data['phases']['matching']['ce']['rtp_acks'] = 0
    report = {'objectives': {}}
    driver.assess(report, data, alternate_applied=False, states=states())
    assert report['objectives']['SHA-09-INTEROP']['status'] == 'FAIL'


def test_hmac_valid_but_routes_not_restored_does_not_pass_interop():
    report = {'objectives': {}}
    state = states()
    state['restored']['routes'] = False
    driver.assess(report, analysis(), alternate_applied=False, states=state)
    assert report['objectives']['SHA-09-INTEROP']['status'] == 'FAIL'


def test_future_uppercase_ipv6_interop_can_pass_when_wire_and_rtp_match():
    data = analysis()
    data['phases']['matching']['oe'] = profile('oe', upper=True)
    data['phases']['alternate']['ce']['source'] = 'fe80::12:abcd'
    report = {'objectives': {}}
    driver.assess(report, data, alternate_applied=True, states=states())
    assert report['objectives']['SHA-09-WIRE']['status'] == 'PASS'
    assert report['objectives']['SHA-09-WIRE']['finding'] == 'CISCO_UPPERCASE_OE_UPPERCASE'
    assert all(v['status'] == 'PASS' for v in report['objectives'].values())


def test_evidence_gate_needs_multiple_hellos():
    data = analysis()
    data['phases']['matching']['ce']['hellos'] = 1
    report = {'objectives': {}}
    driver.assess(report, data, alternate_applied=False, states={})
    assert report['objectives']['SHA-09-WIRE']['status'] == 'FAIL'

class MockLab:
    def __init__(self, path, *, reject_alternate=False):
        self.artifacts = path
        self.oe = 'clab-eigrp-sha6-oe'
        self.ce = 'clab-eigrp-sha6-csr'
        self.address = CISCO
        self.reject_alternate = reject_alternate
        self.events = []

    def deploy(self):
        return 'openeigrp:0.5.34-diivious.dev-amd64'

    def ce_cli(self, text):
        return 'Cisco IOS XE Software 17.03.06'

    def save(self, filename, content):
        (self.artifacts / filename).write_text(content)

    def snapshot(self, name):
        self.events.append(name)

    def configure(self, password):
        self.events.append('configure')

    def alternate(self, address):
        self.events.append('alternate')
        if self.reject_alternate:
            raise RuntimeError('invalid input: link-local')
        self.address = str(ipaddress.ip_address(address))
        return True

    def cisco_password(self, password):
        self.events.append('password:' + password)

    def peer_address(self, role, family):
        assert family == 'ipv6'
        return self.address if role == 'oe' else OE

    def wait(self, reader, predicate, seconds, *, interval):
        raise AssertionError('known IPv6 mismatch; bounded wait')

    def state(self):
        return {'peers': False, 'routes': False}


def test_driver_preserves_evidence_and_runs_mismatch_recovery(tmp_path):
    lab = MockLab(tmp_path)
    data = analysis()
    data['phases']['alternate']['ce']['source'] = 'fe80::12:abcd'
    report = {'objectives': {}}
    with mock.patch.object(driver.capture, 'start'), \
         mock.patch.object(driver.capture, 'stop'), \
         mock.patch.object(driver, 'analyze', return_value=data), \
         mock.patch.object(driver, 'command', return_value='container logs'), \
         mock.patch.object(driver.time, 'sleep'):
        assert not driver.execute(lab, SPEC, report)
    assert report['objectives']['SHA-09-WIRE']['status'] == 'PASS'
    assert report['objectives']['SHA-09-ALT']['status'] == 'PASS'
    assert report['objectives']['SHA-09-INTEROP']['status'] == 'BLOCKED'
    assert lab.events.count('alternate') == 2
    assert 'password:LabWrongSHA256Secret' in lab.events
    assert lab.events[-1] == 'restored'
    assert (tmp_path / 'sha256-ipv6-wire.json').is_file()
    assert report['windows']['matching']['settled'] <= report['windows']['matching']['end']
    assert report['states']['mismatch']['peers'] is False


def test_driver_rejected_alternate_does_not_skip_recovery(tmp_path):
    lab = MockLab(tmp_path, reject_alternate=True)
    report = {'objectives': {}}
    with mock.patch.object(driver.capture, 'start'), \
         mock.patch.object(driver.capture, 'stop'), \
         mock.patch.object(driver, 'analyze', return_value=analysis()), \
         mock.patch.object(driver, 'command', return_value='container logs'), \
         mock.patch.object(driver.time, 'sleep'):
        assert not driver.execute(lab, SPEC, report)
    assert report['objectives']['SHA-09-ALT']['status'] == 'BLOCKED'
    assert 'alternate' not in report['windows']
    assert 'password:LabSHA256Secret' in lab.events
    assert (tmp_path / 'alternate-error.log').is_file()
