#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Offline, standard-library HMAC-SHA256 examination of original protocol-88 PCAP.

Hypotheses are diagnostic only. No digest is declared Cisco-compatible unless
its independently calculated bytes match the captured digest. Wire fields and
checksum are reported as observed; auth sequence zero is never rejected here.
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

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'common'))
import wire

HEADER_SIZE = 20
SHA256_TYPE = 3
SHA256_DIGEST_SIZE = 32
# 4-byte TLV header + 2-byte auth type + 2-byte digest length + 4-byte key ID
# + 4-byte sequence + 8-byte reserved region + 32-byte digest.
SHA256_TLV_SIZE = 56
DIGEST_IN_TLV = 24


def require(value, message):
    if not value:
        raise ValueError(message)


def checksum(packet):
    """The complete EIGRP Internet checksum equals zero when valid."""
    if len(packet) & 1:
        packet += b'\0'
    words = struct.unpack('!%dH' % (len(packet) // 2), packet)
    total = sum(words)
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def packets(path):
    """Yield original EIGRP bytes, with timestamps, for supported PCAP framing."""
    with Path(path).open('rb') as stream:
        header = stream.read(24)
        require(len(header) == 24 and header[:4] in wire.PCAP_MAGIC,
                'invalid or unsupported classic PCAP header')
        order, scale = wire.PCAP_MAGIC[header[:4]]
        major, minor, _, _, snaplen, linktype = struct.unpack(order + 'HHiIII', header[4:])
        require((major, minor) == (2, 4) and 0 < snaplen <= 0xfffffff,
                'invalid PCAP metadata')
        index = 0
        while True:
            record = stream.read(16)
            if not record:
                return
            require(len(record) == 16, 'truncated PCAP record header')
            sec, fraction, size, original = struct.unpack(order + 'IIII', record)
            require(size <= snaplen and size <= original, 'invalid PCAP frame length')
            frame = stream.read(size)
            require(len(frame) == size, 'truncated PCAP frame')
            index += 1
            net = wire.ip_payload(frame, linktype)
            if net and net[3] == 88:
                yield index, sec + fraction * scale, net


def tlvs(packet):
    """Read TLV boundaries without interpreting Cisco's authentication profile."""
    offset = HEADER_SIZE
    while offset < len(packet):
        require(offset + 4 <= len(packet), 'truncated TLV header')
        kind, length = struct.unpack_from('!HH', packet, offset)
        require(length >= 4 and offset + length <= len(packet),
                f'invalid TLV length {length} at offset {offset}')
        yield kind, offset, packet[offset:offset + length]
        offset += length


def keys(password, source):
    """Explicit byte-level alternative key derivations, not Cisco assertions."""
    password = password.encode('utf-8')
    source_text = source.encode('ascii')
    source_binary = ipaddress.ip_address(source).packed
    variants = {
        'open-text': b'\n' + password + source_text,
        'password-text': password + source_text,
        'password-only': password,
        'open-binary': b'\n' + password + source_binary,
        'password-binary': password + source_binary,
        'text-password': source_text + password,
        'password-newline-text': password + b'\n' + source_text,
    }
    address = ipaddress.ip_address(source)
    if address.version == 6:
        expanded = address.exploded.encode('ascii')
        variants['open-text-expanded-ipv6'] = b'\n' + password + expanded
        variants['password-text-expanded-ipv6'] = password + expanded
        variants['open-text-uppercase-ipv6'] = b'\n' + password + source.upper().encode('ascii')
    return variants


def hash_inputs(packet, offset, length):
    """Candidate digest scopes using zeroed authentication digest and checksum."""
    zeroed = bytearray(packet)
    zeroed[offset + DIGEST_IN_TLV:offset + DIGEST_IN_TLV + SHA256_DIGEST_SIZE] = b'\0' * SHA256_DIGEST_SIZE
    result = {}
    for name, zero_checksum in (('zero-checksum', True), ('wire-checksum', False)):
        data = bytearray(zeroed)
        if zero_checksum:
            data[2:4] = b'\0\0'
        result[name + '/full'] = bytes(data)
        result[name + '/header-auth'] = bytes(data[:offset + length])
        result[name + '/auth-onward'] = bytes(data[offset:])
    return result


def examine(packet, source, destination, timestamp, index, password):
    require(len(packet) >= HEADER_SIZE, 'short EIGRP header')
    version, opcode, wire_checksum, flags, rtp_seq, ack, vrid, asn = struct.unpack_from(
        '!BBHIIIHH', packet)
    fields = {
        'pcap_record': index, 'timestamp': timestamp, 'source': source,
        'destination': destination, 'version': version,
        'opcode': wire.OPCODES.get(opcode, f'UNKNOWN_{opcode}'),
        'flags': flags, 'rtp_sequence': rtp_seq, 'ack': ack,
        'vrid': vrid, 'asn': asn, 'packet_length': len(packet),
        'wire_checksum': wire_checksum, 'checksum_ok': checksum(packet) == 0,
        'tlvs': [], 'auth': None,
    }
    for kind, offset, raw in tlvs(packet):
        fields['tlvs'].append({'type': kind, 'offset': offset, 'length': len(raw)})
        if kind != 2:
            continue
        require(fields['auth'] is None, 'multiple authentication TLVs')
        auth = {'offset': offset, 'tlv_hex': raw.hex(), 'tlv_length': len(raw)}
        if len(raw) >= 16:
            kind, tlv_len, auth_type, digest_len, key_id, crypto_seq = struct.unpack_from(
                '!HHHHII', raw)
            auth.update(auth_type=auth_type, digest_length=digest_len,
                        key_id=key_id, auth_sequence=crypto_seq)
        if len(raw) >= DIGEST_IN_TLV:
            auth['reserved_hex'] = raw[16:DIGEST_IN_TLV].hex()
            auth['digest_hex'] = raw[DIGEST_IN_TLV:].hex()
        auth['sha256_shape'] = (auth.get('auth_type') == SHA256_TYPE and
                                auth.get('digest_length') == SHA256_DIGEST_SIZE and
                                len(raw) == SHA256_TLV_SIZE)
        if auth['sha256_shape']:
            target = raw[DIGEST_IN_TLV:]
            inputs = hash_inputs(packet, offset, len(raw))
            observed = []
            for key_name, key in keys(password, source).items():
                for input_name, data in inputs.items():
                    if hmac.compare_digest(hmac.new(key, data, hashlib.sha256).digest(), target):
                        observed.append(key_name + '/' + input_name)
            auth['matches'] = observed
            auth['hmac_input_zeroed_hex'] = inputs['zero-checksum/full'].hex()
            # The lab's key is already available in the Cisco running-config;
            # preserve exact key bytes so independent tools can reproduce it.
            auth['open_text_key_hex'] = keys(password, source)['open-text'].hex()
        fields['auth'] = auth
    return fields


def analyze(path, password, sources=None):
    records = []
    for index, timestamp, net in packets(path):
        family, source, destination, protocol, packet = net
        if sources is None or source in sources:
            records.append(examine(packet, source, destination, timestamp, index, password))
    require(records, 'PCAP contains no EIGRP packets from selected sources')
    matches = Counter(hyp for packet in records for hyp in
                      (packet['auth'] or {}).get('matches', []))
    by_source = {}
    for source in sorted(set(p['source'] for p in records)):
        part = [p for p in records if p['source'] == source]
        auth = [p['auth'] for p in part if p['auth']]
        sha = [a for a in auth if a['sha256_shape']]
        by_source[source] = {
            'packets': len(part), 'bad_checksum': sum(not p['checksum_ok'] for p in part),
            'auth_tlvs': len(auth), 'sha256_tlvs': len(sha),
            'auth_types': dict(Counter(str(a.get('auth_type')) for a in auth)),
            'tlv_lengths': dict(Counter(str(a['tlv_length']) for a in auth)),
            'key_ids': dict(Counter(str(a.get('key_id')) for a in auth)),
            'auth_sequences': dict(Counter(str(a.get('auth_sequence')) for a in auth)),
            'digest_matches': dict(Counter(h for a in sha for h in a['matches'])),
        }
    return {'schema': 'openeigrp-sha256-wire-diagnostic/v1',
            'pcap': str(path), 'packets': records,
            'sources': by_source, 'digest_hypotheses': dict(matches),
            'important': ('A digest match reproduces a captured packet for the named '
                          'key/scope hypothesis; a non-match is not a Cisco algorithm proof. '
                          'Header-only ACKs have no authentication TLV.')}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pcap', type=Path)
    parser.add_argument('--password', required=True,
                        help='disposable lab secret (visible in command/process list)')
    parser.add_argument('--source', action='append', help='optional sender IP filter')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    try:
        data = analyze(args.pcap, args.password, set(args.source) if args.source else None)
        output = json.dumps(data, indent=2) + '\n'
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(output, encoding='utf8')
        else:
            print(output, end='')
    except (OSError, ValueError, UnicodeError) as exc:
        print(f'FAIL SHA256 PCAP examination: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
