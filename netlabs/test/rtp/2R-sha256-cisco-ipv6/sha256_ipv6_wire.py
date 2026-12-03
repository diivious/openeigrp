#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Read original IPv6 protocol-88 PCAP and independently reproduce SHA256.

Only the known direct-password Cisco packet profile is considered. The key
format is tested as a hypothesis, not taken from OpenEIGRP's C implementation.
"""
import hashlib
import hmac
import ipaddress
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'common'))
import wire


def require(condition, message):
    if not condition:
        raise ValueError(message)


def checksum(packet):
    if len(packet) % 2:
        packet += b'\0'
    numbers = struct.unpack('!' + 'H' * (len(packet) // 2), packet)
    total = sum(numbers)
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def packets(path):
    with Path(path).open('rb') as fh:
        header = fh.read(24)
        require(len(header) == 24 and header[:4] in wire.PCAP_MAGIC,
                'unsupported PCAP header')
        order, multiplier = wire.PCAP_MAGIC[header[:4]]
        major, minor, _, _, snaplen, linktype = struct.unpack(order + 'HHiIII', header[4:])
        require((major, minor) == (2, 4) and 0 < snaplen <= 0xfffffff,
                'invalid PCAP metadata')
        count = 0
        while True:
            entry = fh.read(16)
            if not entry:
                break
            require(len(entry) == 16, 'short PCAP record')
            seconds, fraction, length, original = struct.unpack(order + 'IIII', entry)
            require(length <= snaplen and length <= original, 'bad PCAP length')
            frame = fh.read(length)
            require(len(frame) == length, 'truncated PCAP frame')
            count += 1
            ip = wire.ip_payload(frame, linktype)
            if ip and ip[0] == 6 and ip[3] == 88:
                yield count, seconds + fraction * multiplier, ip


def examine(packet, src, dst, timestamp, index, secret):
    require(len(packet) >= 20, 'short EIGRP packet')
    _, opcode, _, flags, seq, ack, _, _ = struct.unpack_from('!BBHIIIHH', packet)
    item = {'pcap_record': index, 'timestamp': timestamp,
            'source': src, 'destination': dst,
            'opcode': wire.OPCODES.get(opcode, f'UNKNOWN_{opcode}'),
            'rtp_sequence': seq, 'ack': ack, 'flags': flags, 'tlvs': [],
            'checksum_ok': checksum(packet) == 0, 'auth': None}
    offset = 20
    while offset < len(packet):
        require(offset + 4 <= len(packet), 'truncated TLV')
        kind, length = struct.unpack_from('!HH', packet, offset)
        require(length >= 4 and offset + length <= len(packet), 'bad TLV length')
        item['tlvs'].append({'type': kind, 'length': length})
        if kind == 2:
            require(item['auth'] is None, 'multiple auth TLVs')
            raw = packet[offset:offset + length]
            auth = {'tlv_hex': raw.hex(), 'sha256_shape': False}
            if length >= 16:
                _, _, alg, digest_len, key_id, crypt_seq = struct.unpack_from('!HHHHII', raw)
                auth.update(auth_type=alg, digest_length=digest_len,
                            key_id=key_id, auth_sequence=crypt_seq)
                auth['sha256_shape'] = alg == 3 and digest_len == 32 and length == 56
            if auth['sha256_shape']:
                # Candidate packet input: checksum and HMAC field zeroed.
                zeroed = bytearray(packet)
                zeroed[2:4] = b'\0\0'
                digest_offset = offset + 24
                target = bytes(zeroed[digest_offset:digest_offset + 32])
                zeroed[digest_offset:digest_offset + 32] = bytes(32)
                source = str(ipaddress.ip_address(src))
                matches = []
                for label, address in (('open-text', source),
                                       ('open-text-uppercase-ipv6', source.upper()),
                                       ('open-text-expanded-ipv6', ipaddress.ip_address(src).exploded),
                                       ('open-text-expanded-uppercase-ipv6',
                                        ipaddress.ip_address(src).exploded.upper())):
                    key = b'\n' + secret.encode('utf-8') + address.encode('ascii')
                    calculated = hmac.new(key, zeroed, hashlib.sha256).digest()
                    if hmac.compare_digest(calculated, target):
                        matches.append(label + '/zero-checksum/full')
                auth['matches'] = matches
            item['auth'] = auth
        offset += length
    return item
