#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
"""Captured Cisco SHA256 keychain HMAC regression (no synthetic digest fixtures)."""

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'common' / 'cisco_sha256_keychain_derive.py'
FIXTURE = Path(__file__).parent / '2R-sha256-keychain-cisco' / 'sha256-keychain-vectors.pcap'
MODULE = importlib.util.spec_from_file_location('cisco_sha256_keychain_derive_tested', SOURCE)
wire = importlib.util.module_from_spec(MODULE)
MODULE.loader.exec_module(wire)

PASSWORD = 'LabSHA256Secret'
KEYS = {'17': 'LabSHA256Key17', '18': 'LabSHA256Key18'}
FIXTURE_SHA256 = 'b739b75722baf26773becc81563c2b356c90daf5bbf77240c6fe9036c3b26670'
EXPECTED = {
    ('10.44.53.1', 17, 'HELLO'): 'f34815bfb093918df182fa33ae80502cf5456274690e2b8ec547976f01c140e5',
    ('10.44.53.2', 17, 'HELLO'): '1bfcdbf2178993b7aa681b3844b7135fe9fd7b5e925f3992d55901890078c871',
    ('10.44.53.1', 18, 'HELLO'): '9accd8616b9537ae81e778a7e88937fe78543a43c65a8f6d4dd4e0c7c340dc44',
    ('10.44.53.2', 18, 'HELLO'): '86d0dacc47cab8684b0163dbaa7055b4275bf3f2a120b076a5dbccdafe3eef58',
    ('10.44.53.1', 17, 'UPDATE'): '0e39f732946dd0fe3b4e676528e2802ed3ecd5a53a3f6d8789054c542908c30c',
    ('10.44.53.2', 17, 'UPDATE'): '8e528cfd507e4fc68bdb3d317adc595d1c6998fdf5c138123dfd01e6e4b5df89',
    ('10.44.53.1', 18, 'UPDATE'): '15fa594d46fd678c2bb6f088f1cadda61f8532645ea8cb1523ddb5585fc103b0',
    ('10.44.53.2', 18, 'UPDATE'): 'e33e63efffb34933f8193a52d36238ee38304d21bf919296cf6e1b98619547e3',
}


def packets():
    return list(wire.pcap_packets(FIXTURE))


def test_captured_fixture_is_unmodified_original_record_bytes():
    assert hashlib.sha256(FIXTURE.read_bytes()).hexdigest() == FIXTURE_SHA256
    assert len(packets()) == 8


def test_hmac_key_requires_keychain_secret_prefix():
    assert wire.hmac_key(PASSWORD, KEYS['17'], '10.44.53.1') == \
        b'LabSHA256Key17\nLabSHA256Secret10.44.53.1'
    assert wire.hmac_key(PASSWORD, None, '10.44.53.1') == \
        b'\nLabSHA256Secret10.44.53.1'


@pytest.mark.parametrize('source,key_id,opcode', sorted(EXPECTED))
def test_captured_cisco_digest_matches(source, key_id, opcode):
    candidates = [(p, wire.auth_fields(p['packet'])) for p in packets() if p['source'] == source]
    chosen = [(p, auth) for p, auth in candidates if auth['key_id'] == key_id and
              wire.verify(p['packet'], source, PASSWORD, KEYS)['opcode'] == opcode]
    assert len(chosen) == 1
    p, auth = chosen[0]
    assert auth['sequence'] == 0
    assert auth['digest'].hex() == EXPECTED[(source, key_id, opcode)]
    result = wire.verify(p['packet'], source, PASSWORD, KEYS)
    assert result['checksum_ok'] and result['valid'], result


def test_capture_analysis_counts_both_peers_keys_and_packet_types():
    result = wire.analyze([FIXTURE], PASSWORD, KEYS)
    assert result['total_sha256'] == result['matched'] == 8
    assert result['failed'] == result['unknown_keys'] == 0
    assert len(result['by_source_key_opcode']) == 8


@pytest.mark.parametrize('field', ['direct', 'key17', 'key18'])
def test_wrong_password_or_keychain_secret_is_rejected(field):
    keys = KEYS.copy()
    password = PASSWORD
    if field == 'direct':
        password = PASSWORD + '!'
    elif field == 'key17':
        keys['17'] += '!'
    else:
        keys['18'] += '!'
    result = wire.analyze([FIXTURE], password, keys)
    assert result['matched'] == (0 if field == 'direct' else 4)
    assert result['failed'] == (8 if field == 'direct' else 4)


def test_direct_password_alone_does_not_verify_keychain_packets():
    result = wire.analyze([FIXTURE], PASSWORD, {})
    assert result['matched'] == 0
    assert result['failed'] == result['unknown_keys'] == 8


def test_key_id_is_in_authenticated_packet():
    p = packets()[0]
    changed = bytearray(p['packet'])
    # key ID occupies EIGRP TLV offset + 8, at offset 28 in this fixture.
    assert wire.auth_fields(changed)['key_id'] == 17
    changed[28:32] = struct.pack('!I', 18)
    changed[2:4] = b'\0\0'
    changed[2:4] = struct.pack('!H', wire.eigrp_checksum(bytes(changed)))
    result = wire.verify(bytes(changed), p['source'], PASSWORD, KEYS)
    assert result['checksum_ok']
    assert not result['valid']


def test_changed_digest_with_recomputed_checksum_is_rejected():
    p = packets()[0]
    changed = bytearray(p['packet'])
    changed[44] ^= 1
    changed[2:4] = b'\0\0'
    changed[2:4] = struct.pack('!H', wire.eigrp_checksum(bytes(changed)))
    result = wire.verify(bytes(changed), p['source'], PASSWORD, KEYS)
    assert result['checksum_ok'] and not result['valid']


def test_changed_ip_source_is_rejected():
    p = packets()[0]
    result = wire.verify(p['packet'], '10.44.53.2', PASSWORD, KEYS)
    assert result['checksum_ok'] and not result['valid']


def test_truncated_pcap_is_rejected(tmp_path):
    damaged = tmp_path / 'truncated.pcap'
    damaged.write_bytes(FIXTURE.read_bytes()[:-8])
    with pytest.raises(ValueError, match='truncated'):
        list(wire.pcap_packets(damaged))


def test_command_line_success_and_failure(tmp_path):
    cfg = tmp_path / 'secrets.json'
    cfg.write_text(json.dumps({'password': PASSWORD, 'keys': KEYS}))
    output = tmp_path / 'result.json'
    cmd = [sys.executable, str(SOURCE), '--pcap', str(FIXTURE), '--config', str(cfg),
           '--output', str(output)]
    good = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert good.returncode == 0, good.stderr
    assert json.loads(output.read_text())['matched'] == 8
    cfg.write_text(json.dumps({'password': 'incorrect', 'keys': KEYS}))
    bad = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert bad.returncode == 1
    assert json.loads(output.read_text())['failed'] == 8
