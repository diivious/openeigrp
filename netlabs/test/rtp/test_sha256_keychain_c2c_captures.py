#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Independent verification of four real CSR1000v SHA256 keychain captures.

Captures are original Cisco-to-Cisco Ethernet PCAP files, recorded on one
interface in each run. These tests validate the signed packet bytes, not
previous diagnostic JSON, Cisco CLI output or synthetic packet generators.
"""

from collections import Counter
import hashlib
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / 'common' / 'cisco_sha256_keychain_derive.py'
FIXTURES = Path(__file__).parent / 'fixtures' / 'sha256-cisco-keychain-20261203'
spec = importlib.util.spec_from_file_location('cisco_sha256_c2c_derive', MODULE_PATH)
wire = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wire)

PASSWORD = 'LabSHA256Secret'   # disposable StormTrooper lab credential
KEYS = {'17': 'LabSHA256Key17', '18': 'LabSHA256Key18'}
WRONG_KEY = 'LabSHA256Wrong17'

# Original, unmodified one-interface captures from the four live CSR1000v runs.
CAPTURES = {
    'kc05-accept': ('fc45d88ecab0b9e9c385dec49b744136e53e8d36b526b817bd5bba357c6d355f', 243),
    'kc04-key-id': ('4d315a81b5ca19e04fed81e4cd5390841bf21138177b9eed17db0a3852bb68f6', 242),
    'kc06-rollover': ('e409b2f66c50690b911ea38a899ebffe07a5900257a968f002ba7783a5e8d446', 262),
    'kc03-secret': ('e16cb5d30dfb026a31a288ad1be9961bacda7fff696488b7864e230d3a2e0cf8', 201),
}


def capture(name):
    return FIXTURES / (name + '.pcap')


@pytest.mark.parametrize('name', sorted(CAPTURES))
def test_cisco_capture_integrity_and_packet_count(name):
    digest, total = CAPTURES[name]
    path = capture(name)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
    assert sum(wire.auth_fields(p['packet']) is not None
               for p in wire.pcap_packets(path)) == total


@pytest.mark.parametrize('name', ['kc04-key-id', 'kc05-accept', 'kc06-rollover'])
def test_valid_keychain_hmac_across_cisco_receive_and_rollover(name):
    report = wire.analyze([capture(name)], PASSWORD, KEYS)
    assert report['total_sha256'] == CAPTURES[name][1]
    assert report['matched'] == report['total_sha256']
    assert report['failed'] == report['unknown_keys'] == 0
    # The authenticated HELLO and UPDATE frames from both Cisco routers
    # must verify, even when the routers select different send key IDs.
    sources = {k.split(' / ')[0] for k in report['by_source_key_opcode']}
    opcodes = {k.split(' / ')[-1] for k in report['by_source_key_opcode']}
    assert sources == {'10.44.53.1', '10.44.53.2'}
    assert opcodes == {'HELLO', 'UPDATE'}


def test_rollover_digest_matches_both_key_ids_in_both_directions():
    report = wire.analyze([capture('kc06-rollover')], PASSWORD, KEYS)
    source_ids = {(parts[0], parts[1]) for name in report['by_source_key_opcode']
                  for parts in [name.split(' / ')]}
    assert source_ids == {('10.44.53.1', 'key 17'), ('10.44.53.1', 'key 18'),
                          ('10.44.53.2', 'key 17'), ('10.44.53.2', 'key 18')}
    assert sum(n for key, n in report['by_source_key_opcode'].items()
               if key.endswith('/ UPDATE')) == 11


def test_unknown_key_id_packet_can_be_validly_signed():
    # KC-04 changed Cisco CSR2's send ID to 18 while CSR1 lacked that key.
    # A valid HMAC under the test's key 18 does not imply CSR1 accepted it.
    report = wire.analyze([capture('kc04-key-id')], PASSWORD, KEYS)
    assert sum(n for k, n in report['by_source_key_opcode'].items()
               if k.startswith('10.44.53.2 / key 18')) == 82
    without_key18 = wire.analyze([capture('kc04-key-id')], PASSWORD,
                                 {'17': KEYS['17']})
    assert without_key18['unknown_keys'] == without_key18['failed'] == 82
    assert without_key18['matched'] == 160


def test_expired_accept_lifetime_does_not_change_transmitted_digest():
    # KC-05 deliberately expired CSR2's receive accept lifetime, while both
    # senders continued signing correctly with key 17. Cryptographic validity
    # and IOS receive policy are independent checks.
    report = wire.analyze([capture('kc05-accept')], PASSWORD, KEYS)
    assert report['matched'] == 243
    assert report['by_source_key_opcode']['10.44.53.1 / key 17 / UPDATE'] == 45


def test_wrong_secret_is_reconstructed_and_isolated_to_csr2():
    # KC-03 changed only CSR2's key 17 string to LabSHA256Wrong17; the
    # receiver rejected authentication, although CSR2's packets remained
    # correctly signed using that deliberately incorrect configured secret.
    counts = Counter()
    for p in wire.pcap_packets(capture('kc03-secret')):
        original = wire.verify(p['packet'], p['source'], PASSWORD, KEYS)
        if not original['authenticated']:
            continue
        assert original['checksum_ok']
        if original['valid']:
            counts['normal'] += 1
            continue
        assert p['source'] == '10.44.53.2'
        assert original['key_id'] == 17 and original['opcode'] == 'HELLO'
        alternate = wire.verify(p['packet'], p['source'], PASSWORD,
                                {'17': WRONG_KEY, '18': KEYS['18']})
        assert alternate['checksum_ok'] and alternate['valid']
        counts['negative-secret'] += 1
    assert counts == {'normal': 163, 'negative-secret': 38}


def test_wrong_secret_and_password_fail_closed():
    path = capture('kc06-rollover')
    for key in ['17', '18']:
        changed = KEYS.copy()
        changed[key] += 'incorrect'
        report = wire.analyze([path], PASSWORD, changed)
        assert report['matched'] > 0 and report['failed'] > 0
    report = wire.analyze([path], PASSWORD + 'incorrect', KEYS)
    assert report['matched'] == 0 and report['failed'] == 262
