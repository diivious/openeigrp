#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Cisco SHA256 keychain receive/send, lifetimes and rollover in portable C.

Fixture: CSR1000v IOS XE 17.03.06, KC-05/KC-06, keys 17/18, both sources.
The C harness compiles and invokes the actual eigrp_auth.c implementation.
"""

import hashlib
import hmac
import ipaddress
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = next(p for p in Path(__file__).resolve().parents
            if (p / 'eigrp' / 'code' / 'eigrp_auth.c').is_file())
CODE = ROOT / 'eigrp' / 'code'
PCAP = Path(__file__).with_name('fixtures') / 'cisco-sha256-keychain-vectors.pcap'
PASSWORD = b'LabSHA256Secret'
SECRETS = {17: b'LabSHA256Key17', 18: b'LabSHA256Key18'}


def packets():
    data = PCAP.read_bytes()
    assert data[:4] == b'\xd4\xc3\xb2\xa1'
    assert struct.unpack_from('<HHiIII', data, 4)[0:2] == (2, 4)
    assert struct.unpack_from('<I', data, 20)[0] == 1  # Ethernet
    pos = 24
    found = []
    while pos < len(data):
        assert pos + 16 <= len(data)
        cap = struct.unpack_from('<I', data, pos + 8)[0]
        pos += 16
        assert pos + cap <= len(data)
        frame = data[pos:pos + cap]
        pos += cap
        assert frame[12:14] == b'\x08\x00'
        ip = frame[14:]
        ihl = 4 * (ip[0] & 15)
        assert ip[9] == 88
        length = struct.unpack_from('!H', ip, 2)[0]
        payload = ip[ihl:length]
        source = str(ipaddress.IPv4Address(ip[12:16]))
        typ, size, alg, dlen, kid, seq = struct.unpack_from('!HHHHII', payload, 20)
        assert (typ, size, alg, dlen, seq) == (2, 56, 3, 32, 0)
        assert kid in SECRETS
        buf = bytearray(payload)
        buf[2:4] = b'\0\0'
        buf[44:76] = bytes(32)
        key = SECRETS[kid] + b'\n' + PASSWORD + source.encode('ascii')
        assert hmac.compare_digest(hmac.digest(key, buf, 'sha256'), payload[44:76])
        found.append((payload, source, kid))
    return found


def test_cisco_keychain_vectors():
    found = packets()
    assert len(found) == 8
    assert {(source, kid) for _, source, kid in found} == {
        ('10.44.53.1', 17), ('10.44.53.2', 17),
        ('10.44.53.1', 18), ('10.44.53.2', 18),
    }
    assert {payload[1] for payload, _, _ in found} == {1, 5}


def test_cisco_keychain_portable():
    source = r'''
#include <arpa/inet.h>
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "eigrp_auth.c"

static uint32_t send_id = 17;
static bool send_ok = true, accept17 = true, accept18 = true;
static bool wrong_secret = false;
static uint32_t accepted_id;
static unsigned send_lookups, receive_lookups;

static bool key_copy(uint32_t id, char *key, size_t capacity)
{
    const char *secret = id == 17 ? "LabSHA256Key17" : "LabSHA256Key18";
    size_t len = strlen(secret) + 1;
    if (len > capacity) return false;
    if (wrong_secret) secret = "LabSHA256Wrong";
    len = strlen(secret) + 1;
    if (len > capacity) return false;
    memcpy(key, secret, len);
    return true;
}
bool eigrp_sys_auth_key_lookup(const char *name, uint32_t *id,
                               char *key, size_t capacity)
{
    ++send_lookups;
    if (!send_ok || strcmp(name, "OE05SHA") || !id) return false;
    *id = send_id;
    return key_copy(*id, key, capacity);
}
bool eigrp_sys_auth_key_accept(const char *name, uint32_t id,
                               char *key, size_t capacity)
{
    ++receive_lookups;
    accepted_id = id;
    if (strcmp(name, "OE05SHA") || (id != 17 && id != 18))
        return false;
    if ((id == 17 && !accept17) || (id == 18 && !accept18))
        return false;
    return key_copy(id, key, capacity);
}
void eigrp_log(eigrp_log_level_t level, const char *fmt, ...)
{
    (void)level; (void)fmt;
}
const char *eigrp_intf_name_string(eigrp_intf_t *ei)
{
    return ei->name;
}
static eigrp_stream_t *load(const char *filename, size_t expected)
{
    FILE *f = fopen(filename, "rb");
    uint8_t wire[256];
    eigrp_stream_t *s;
    assert(f != NULL && expected <= sizeof(wire));
    assert(fread(wire, 1, expected, f) == expected && fgetc(f) == EOF);
    fclose(f);
    s = eigrp_stream_create(sizeof(wire));
    assert(s && eigrp_stream_put(s, wire, expected) == expected);
    assert(eigrp_checksum(s->data, s->endp) == 0);
    return s;
}
static void address_set(eigrp_intf_t *ei, eigrp_nbr_t *nbr,
                        const char *address)
{
    ei->address.address.afi = EIGRP_AFI_IPV4;
    assert(inet_pton(AF_INET, address, ei->address.address.bytes) == 1);
    nbr->ei = ei;
    nbr->src.afi = AF_INET;
    assert(inet_pton(AF_INET, address, &nbr->src.ip.v4) == 1);
}
static struct TLV_SHA256_Authentication_Type *auth_get(eigrp_stream_t *s)
{
    return (void *)(s->data + EIGRP_HEADER_LEN);
}
static bool check(eigrp_stream_t *s, eigrp_nbr_t *nbr)
{
    return eigrp_check_sha256_digest(s, auth_get(s), nbr,
                                    EIGRP_AUTH_UPDATE_FLAG) != 0;
}
int main(int argc, char **argv)
{
    eigrp_intf_t ei = {0};
    eigrp_nbr_t nbr = {0};
    eigrp_stream_t *s;
    unsigned i;
    char source[64];
    uint8_t expected[32], saved;
    struct TLV_SHA256_Authentication_Type *auth;
    struct eigrp_header *header;
    uint32_t id;
    assert(argc == 9);
    ei.name = "sha256-keychain";
    ei.params.auth_type = EIGRP_AUTH_TYPE_SHA256;
    ei.params.auth_password = "LabSHA256Secret";
    ei.params.auth_keychain = "OE05SHA";

    for (i = 1; i < 9; ++i) {
        s = load(argv[i], i == 1 ? 96 : i == 2 ? 106 :
                 i == 3 || i == 4 ? 76 : i == 5 || i == 6 ? 96 : 121);
        strcpy(source, (i == 1 || i == 4 || i == 5 || i == 7)
                       ? "10.44.53.1" : "10.44.53.2");
        address_set(&ei, &nbr, source);
        nbr.crypt_seqnum = 0;
        auth = auth_get(s);
        id = ntohl(auth->key_id);
        assert(id == (i <= 4 ? 17u : 18u));
        assert(auth->key_sequence == 0);
        assert(check(s, &nbr));
        assert(accepted_id == id);
        assert(nbr.crypt_seqnum == 0);
        assert(eigrp_auth_discovery_sequence_accept(&nbr,
                    (const struct eigrp_header *)s->data));

        /* Reject expired accept lifetimes, without consulting send keys. */
        send_lookups = receive_lookups = 0;
        if (id == 17) accept17 = false;
        else accept18 = false;
        assert(!check(s, &nbr));
        assert(send_lookups == 0);
        assert(receive_lookups == 1);
        accept17 = accept18 = true;

        wrong_secret = true;
        assert(!check(s, &nbr));
        wrong_secret = false;
        ei.params.auth_password = "wrong-password";
        assert(!check(s, &nbr));
        ei.params.auth_password = "LabSHA256Secret";
        saved = auth->digest[0];
        auth->digest[0] ^= 1;
        assert(!check(s, &nbr));
        auth->digest[0] = saved;
        saved = s->data[s->endp - 1];
        s->data[s->endp - 1] ^= 1;
        assert(!check(s, &nbr));
        s->data[s->endp - 1] = saved;
        address_set(&ei, &nbr, "10.44.53.99");
        assert(!check(s, &nbr));
        address_set(&ei, &nbr, source);
        assert(check(s, &nbr));
        auth->key_id = htonl(99);
        assert(!check(s, &nbr));
        auth->key_id = htonl(id);
        assert(check(s, &nbr));

        /* Signing the unmodified Cisco packet must reproduce its digest. */
        memcpy(expected, auth->digest, sizeof(expected));
        header = (struct eigrp_header *)s->data;
        header->checksum = 0;
        send_id = id;
        assert(eigrp_make_sha256_digest(&ei, s,
                   EIGRP_AUTH_UPDATE_FLAG) == 32);
        assert(memcmp(expected, auth_get(s)->digest, sizeof(expected)) == 0);
        assert(ntohl(auth_get(s)->key_id) == id);
        eigrp_stream_free(s);
    }

    /* A queued packet encoded under 17 must be re-signed with the new
     * current send key 18, and its final key ID must also change. */
    s = eigrp_stream_create(256);
    assert(s != NULL);
    header = (struct eigrp_header *)s->data;
    assert(eigrp_stream_put(s, (uint8_t[20]){0}, 20) == 20);
    header->version = 2;
    header->opcode = EIGRP_OPC_HELLO;
    send_id = 17;
    assert(eigrp_auth_tlv_sha256_encode(s, &ei) == 56);
    assert(ntohl(auth_get(s)->key_id) == 17);
    send_id = 18;
    address_set(&ei, &nbr, "10.44.53.1");
    assert(eigrp_make_sha256_digest(&ei, s,
               EIGRP_AUTH_BASIC_HELLO_FLAG) == 32);
    assert(ntohl(auth_get(s)->key_id) == 18);
    header->checksum = 0;
    header->checksum = htons(eigrp_checksum(s->data, s->endp));
    nbr.crypt_seqnum = 0;
    assert(check(s, &nbr));

    /* Nonzero sequence ordering remains enforced during key rollover. */
    auth = auth_get(s);
    auth->key_sequence = htonl(10);
    header->checksum = 0;
    assert(eigrp_make_sha256_digest(&ei, s,
               EIGRP_AUTH_BASIC_HELLO_FLAG) == 32);
    header->checksum = htons(eigrp_checksum(s->data, s->endp));
    assert(check(s, &nbr));
    assert(!check(s, &nbr));
    send_id = 17;
    auth->key_sequence = htonl(11);
    header->checksum = 0;
    assert(eigrp_make_sha256_digest(&ei, s,
               EIGRP_AUTH_BASIC_HELLO_FLAG) == 32);
    header->checksum = htons(eigrp_checksum(s->data, s->endp));
    assert(ntohl(auth_get(s)->key_id) == 17);
    assert(check(s, &nbr));
    assert(ntohl(nbr.crypt_seqnum) == 11);

    /* No valid send key means no SHA256 TLV or HMAC, never cleartext. */
    send_ok = false;
    assert(eigrp_auth_tlv_sha256_encode(s, &ei) == 0);
    assert(eigrp_make_sha256_digest(&ei, s, 0) == 0);
    send_ok = true;
    ei.params.auth_keychain = NULL;
    nbr.crypt_seqnum = 0;
    assert(!check(s, &nbr));
    assert(eigrp_auth_material_available(&ei));
    ei.params.auth_password = NULL;
    ei.params.auth_keychain = "OE05SHA";
    assert(!eigrp_auth_material_available(&ei));
    assert(eigrp_auth_tlv_sha256_encode(s, &ei) == 0);
    assert(!check(s, &nbr));
    ei.params.auth_password = "LabSHA256Secret";
    ei.params.auth_keychain = NULL;
    assert(eigrp_auth_tlv_sha256_encode(s, &ei) == 56);
    assert(ntohl(((struct TLV_SHA256_Authentication_Type *)
                    (s->data + s->endp - 56))->key_id) == 0);
    eigrp_stream_free(s);
    return 0;
}
'''
    entries = packets()
    with tempfile.TemporaryDirectory(prefix='eigrp-sha256-keychain-') as tmp:
        root = Path(tmp)
        paths = []
        for idx, (payload, _, _) in enumerate(entries, start=1):
            path = root / f'cisco-{idx}.bin'
            path.write_bytes(payload)
            paths.append(str(path))
        cfile = root / 'keychain.c'
        binary = root / 'keychain'
        cfile.write_text(source)
        linker_gc = '-Wl,-dead_strip' if sys.platform == 'darwin' else '-Wl,--gc-sections'
        subprocess.run([
            'cc', '-std=c11', '-D_POSIX_C_SOURCE=200809L',
            '-DEIGRP_DISABLE_SNMP', '-Wall', '-Wextra', '-Werror',
            '-Wno-unused-parameter', '-ffunction-sections', '-fdata-sections',
            f'-I{CODE}', str(cfile), str(CODE / 'eigrp_md5.c'),
            str(CODE / 'eigrp_sha256.c'), str(CODE / 'eigrp_memory.c'),
            str(CODE / 'eigrp_stream.c'), str(CODE / 'eigrp_checksum.c'),
            linker_gc, '-pthread', '-o', str(binary),
        ], check=True, cwd=ROOT)
        subprocess.run([str(binary), *paths], check=True, cwd=ROOT)
