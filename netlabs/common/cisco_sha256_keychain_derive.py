#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
"""Independent Cisco EIGRP HMAC-SHA256 keychain verification from raw PCAP.

Tested against IOS XE 17.03.06 with direct password plus keychain. The
reported derivation is an observed Cisco wire behavior, not an RFC inference.
Does not transmit packets or modify any EIGRP implementation.
"""

import argparse
from collections import Counter
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import struct
import sys

AUTH_TLV = 2
SHA256_TYPE = 3
SHA256_LEN = 32
AUTH_TLV_LEN = 56
AUTH_DIGEST_OFFSET = 24
EIGRP_HEADER_LEN = 20


def eigrp_checksum(data):
    if len(data) % 2:
        data += b'\x00'
    value = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while value >> 16:
        value = (value & 0xffff) + (value >> 16)
    return (~value) & 0xffff


def pcap_packets(path):
    """Yield original protocol-88 EIGRP payloads from classic Ethernet PCAP."""
    with Path(path).open('rb') as stream:
        head = stream.read(24)
        if len(head) != 24:
            raise ValueError('truncated PCAP header')
        magic = head[:4]
        if magic == b'\xd4\xc3\xb2\xa1':
            order, scale = '<', 1e-6
        elif magic == b'\xa1\xb2\xc3\xd4':
            order, scale = '>', 1e-6
        elif magic == b'\x4d\x3c\xb2\xa1':
            order, scale = '<', 1e-9
        elif magic == b'\xa1\xb2\x3c\x4d':
            order, scale = '>', 1e-9
        else:
            raise ValueError('unsupported PCAP magic')
        major, minor, _, _, snaplen, linktype = struct.unpack(order + 'HHiIII', head[4:])
        if (major, minor) != (2, 4) or linktype != 1 or not 0 < snaplen <= 1048576:
            raise ValueError('expected classic Ethernet PCAP v2.4')
        index = 0
        while True:
            record = stream.read(16)
            if not record:
                break
            if len(record) != 16:
                raise ValueError('truncated PCAP record header')
            sec, fraction, count, original = struct.unpack(order + 'IIII', record)
            if count > snaplen or count > original:
                raise ValueError('invalid PCAP record length')
            frame = stream.read(count)
            if len(frame) != count:
                raise ValueError('truncated PCAP frame')
            index += 1
            if len(frame) < 14:
                continue
            typ = int.from_bytes(frame[12:14], 'big')
            pos = 14
            for _ in range(2):
                if typ not in (0x8100, 0x88a8):
                    break
                if len(frame) < pos + 4:
                    raise ValueError('truncated VLAN header')
                typ = int.from_bytes(frame[pos + 2:pos + 4], 'big')
                pos += 4
            if typ != 0x0800 or len(frame) < pos + 20:
                continue
            ip = frame[pos:]
            if ip[0] >> 4 != 4:
                continue
            ihl = (ip[0] & 0x0f) * 4
            if ihl < 20 or len(ip) < ihl:
                raise ValueError('invalid IPv4 header')
            total = int.from_bytes(ip[2:4], 'big')
            if total < ihl or total > len(ip):
                raise ValueError('invalid IPv4 total length')
            if ip[9] != 88:
                continue
            if int.from_bytes(ip[6:8], 'big') & 0x3fff:
                raise ValueError('fragmented EIGRP IPv4 is unsupported')
            src = str(ipaddress.IPv4Address(ip[12:16]))
            dst = str(ipaddress.IPv4Address(ip[16:20]))
            yield {'record': index, 'timestamp': sec + fraction * scale,
                   'source': src, 'destination': dst, 'packet': ip[ihl:total]}


def auth_fields(packet):
    if len(packet) < EIGRP_HEADER_LEN:
        raise ValueError('short EIGRP header')
    offset = EIGRP_HEADER_LEN
    auth = None
    while offset < len(packet):
        if offset + 4 > len(packet):
            raise ValueError('truncated EIGRP TLV')
        kind, length = struct.unpack_from('!HH', packet, offset)
        if length < 4 or offset + length > len(packet):
            raise ValueError('invalid EIGRP TLV length')
        if kind == AUTH_TLV:
            if auth is not None:
                raise ValueError('multiple EIGRP authentication TLVs')
            if length != AUTH_TLV_LEN:
                raise ValueError('unexpected authentication TLV length')
            typ, digest_len, key_id, sequence = struct.unpack_from('!HHII', packet, offset + 4)
            if typ != SHA256_TYPE or digest_len != SHA256_LEN:
                raise ValueError('authentication is not Cisco HMAC-SHA256')
            digest_at = offset + AUTH_DIGEST_OFFSET
            auth = {'key_id': key_id, 'sequence': sequence,
                    'digest': packet[digest_at:digest_at + SHA256_LEN],
                    'digest_at': digest_at}
        offset += length
    return auth


def hmac_key(password, key_string, source):
    """Cisco SHA256 keychain: key-string + newline + SHA password + IP text."""
    return (key_string.encode('utf-8') if key_string is not None else b'') + \
           b'\n' + password.encode('utf-8') + source.encode('ascii')


def verify(packet, source, password, keys):
    """Return observed fields and independent digest validation result."""
    checksum_ok = eigrp_checksum(packet) == 0
    opcode = {1: 'UPDATE', 3: 'QUERY', 4: 'REPLY', 5: 'HELLO', 10: 'SIA-QUERY',
              11: 'SIA-REPLY'}.get(packet[1] if len(packet) > 1 else -1, 'UNKNOWN')
    fields = auth_fields(packet)
    output = {'source': source, 'opcode': opcode, 'length': len(packet),
              'checksum_ok': checksum_ok, 'authenticated': fields is not None}
    if fields is None:
        return output
    key_id = fields['key_id']
    output.update(key_id=key_id, sequence=fields['sequence'])
    if key_id != 0 and str(key_id) not in keys:
        output.update(valid=False, reason='unknown key ID')
        return output
    material = keys[str(key_id)] if key_id else None
    inp = bytearray(packet)
    inp[2:4] = b'\0\0'
    inp[fields['digest_at']:fields['digest_at'] + SHA256_LEN] = bytes(SHA256_LEN)
    key = hmac_key(password, material, source)
    calculated = hmac.digest(key, bytes(inp), 'sha256')
    valid = checksum_ok and hmac.compare_digest(calculated, fields['digest'])
    output.update(valid=valid, reason='match' if valid else 'HMAC/checksum mismatch')
    return output


def analyze(paths, password, keys):
    """Reprocess raw packets; do not trust or consume diagnostic JSON."""
    summary = {'pcaps': [], 'total_sha256': 0, 'matched': 0, 'failed': 0,
               'unknown_keys': 0, 'by_source_key_opcode': {}, 'failures': []}
    counts = Counter()
    for path in paths:
        total, authenticated = 0, 0
        for entry in pcap_packets(path):
            total += 1
            item = verify(entry['packet'], entry['source'], password, keys)
            if not item['authenticated']:
                continue
            authenticated += 1
            summary['total_sha256'] += 1
            label = ('%s / key %d / %s' % (item['source'], item['key_id'], item['opcode']))
            if item.get('valid'):
                summary['matched'] += 1
                counts[label] += 1
            else:
                summary['failed'] += 1
                if item.get('reason') == 'unknown key ID':
                    summary['unknown_keys'] += 1
                summary['failures'].append({'pcap': str(path), 'record': entry['record'],
                                            'source': item['source'], 'key_id': item['key_id'],
                                            'reason': item['reason']})
        summary['pcaps'].append({'path': str(path), 'eigrp_packets': total,
                                  'sha256_packets': authenticated})
    summary['by_source_key_opcode'] = dict(sorted(counts.items()))
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pcap', required=True, action='append', type=Path,
                        help='original Cisco EIGRP Ethernet PCAP; repeatable')
    parser.add_argument('--config', required=True, type=Path,
                        help='JSON with password and keys (use disposable lab secrets)')
    parser.add_argument('--output', type=Path, help='write JSON report')
    args = parser.parse_args(argv)
    try:
        cfg = json.loads(args.config.read_text())
        if not isinstance(cfg.get('password'), str) or not isinstance(cfg.get('keys'), dict):
            raise ValueError('config must contain string password and keys object')
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in cfg['keys'].items()):
            raise ValueError('keys must map string key IDs to string secrets')
        result = analyze(args.pcap, cfg['password'], cfg['keys'])
        rendered = json.dumps(result, indent=2) + '\n'
        if args.output:
            args.output.write_text(rendered)
        else:
            print(rendered, end='')
        return 0 if result['total_sha256'] and not result['failed'] else 1
    except (OSError, ValueError, KeyError, struct.error) as exc:
        print('SHA256 keychain analysis failed: ' + str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
