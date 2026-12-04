#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Independent SHA256 candidate hashes and RTP evidence from original Cisco PCAP.

Never infer an HMAC formula from adjacency alone. A non-match against these
explicit candidates is reported as unresolved, not an unsupported profile.
"""
from collections import Counter
import hashlib
import hmac
import ipaddress
import struct

import cisco_sha256_wire as sha256_wire

ROUTE_TLVS = {0x0102, 0x0103, 0x0402, 0x0403, 0x0602, 0x0603}


def candidate_keys(secret, source):
    """Test explicit secret, IP-text, and IP-binary constructions."""
    key = secret.encode('utf8')
    addr = ipaddress.ip_address(source)
    text = str(addr).encode('ascii')
    return {
        'newline-secret-source': b'\n' + key + text,
        'secret-source': key + text,
        'secret': key,
        'newline-secret-binary-source': b'\n' + key + addr.packed,
        'secret-binary-source': key + addr.packed,
        'source-secret': text + key,
    }


def inspect_packet(packet, source, destination, stamp, index, candidates):
    item = sha256_wire.examine(packet, source, destination, stamp, index, '')
    item['tlv_types'] = [v['type'] for v in item['tlvs']]
    item['route_tlvs'] = [t for t in item['tlv_types'] if t in ROUTE_TLVS]
    auth = item.get('auth')
    if auth and auth.get('sha256_shape'):
        scope = sha256_wire.hash_inputs(packet, auth['offset'], auth['tlv_length'])
        digest = bytes.fromhex(auth['digest_hex'])
        matches = []
        for label, secret in candidates.items():
            for key_name, key in candidate_keys(secret, source).items():
                for input_name, data in scope.items():
                    if hmac.compare_digest(hmac.new(key, data, hashlib.sha256).digest(), digest):
                        matches.append({'secret': label, 'key': key_name, 'input': input_name})
        auth['candidate_matches'] = matches
        # No implicit key-ID or sequence-number validity assumptions.
        auth.pop('matches', None)
        auth.pop('open_text_key_hex', None)
    return item


def analyze(path, candidates, addresses):
    items = []
    for index, stamp, net in sha256_wire.packets(path):
        family, source, dest, _, packet = net
        if family == 4 and source in addresses:
            items.append(inspect_packet(packet, source, dest, stamp, index, candidates))
    if not items:
        raise AssertionError('no Cisco EIGRP packets captured')
    return items


def window(records, sources, start, end):
    """Separate each experimental window, including its post-change traffic."""
    packets = [p for p in records if start <= p['timestamp'] < end and p['source'] in sources]
    result = {}
    for sender in sources:
        selected = [p for p in packets if p['source'] == sender]
        sha = [p for p in selected if p.get('auth') and p['auth'].get('sha256_shape')]
        auth = [p for p in selected if p.get('auth')]
        result[sender] = {
            'packets': len(selected), 'authenticated_sha256': len(sha),
            'bare_acks': sum(p['opcode'] == 'HELLO' and p['ack'] and not p['tlvs'] for p in selected),
            'bad_checksums': sum(not p['checksum_ok'] for p in selected),
            'auth_types': dict(Counter(str(p['auth'].get('auth_type')) for p in auth)),
            'tlv_lengths': dict(Counter(str(p['auth']['tlv_length']) for p in auth)),
            'key_ids': dict(Counter(str(p['auth']['key_id']) for p in sha)),
            'auth_sequences': dict(Counter(str(p['auth']['auth_sequence']) for p in sha)),
            'digest_matches': [m for p in sha for m in p['auth']['candidate_matches']],
            'hellos': sum(p['opcode'] == 'HELLO' and not p['ack'] for p in sha),
            'init_updates': sum(p['opcode'] == 'UPDATE' and p['flags'] & 1 for p in sha),
            'route_updates': sum(p['opcode'] == 'UPDATE' and bool(p['route_tlvs']) for p in sha),
            'authenticated_packets': [p['pcap_record'] for p in sha],
        }
    return result


def route_acks(records, source, destination, start, end, *, expected_key=None):
    """Count Cisco route UPDATEs followed by peer ACKs in the same phase."""
    packets = [p for p in records if start <= p['timestamp'] < end]
    sent = [p for p in packets if p['source'] == source and p['destination'] in (destination, '224.0.0.10')
            and p['opcode'] == 'UPDATE' and p['route_tlvs'] and p['rtp_sequence']
            and p.get('auth') and p['auth'].get('sha256_shape')
            and (expected_key is None or p['auth']['key_id'] == expected_key)]
    acked = [p for p in sent if any(q['source'] == destination and q['destination'] == source
              and q['timestamp'] >= p['timestamp'] and q['ack'] == p['rtp_sequence']
              for q in packets)]
    return {'route_updates': len(sent), 'acknowledged': len(acked),
            'sequences': [p['rtp_sequence'] for p in acked]}


def has_id(profile, sender, key_id, count=2):
    return profile.get(sender, {}).get('key_ids', {}).get(str(key_id), 0) >= count


def valid_control(profile, addresses):
    """Require independently reproduced direct-password HMAC in both directions."""
    for src in addresses:
        item = profile[src]
        if item['hellos'] < 2 or item['bad_checksums'] or not has_id(profile, src, 0):
            return False
        if not any(m['secret'] == 'direct' and m['key'] == 'newline-secret-source'
                   and m['input'] == 'zero-checksum/full' for m in item['digest_matches']):
            return False
    return True
