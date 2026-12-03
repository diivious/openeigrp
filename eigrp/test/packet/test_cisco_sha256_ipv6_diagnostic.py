#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Verify Cisco IPv6 direct-password SHA256 using captured packet bytes.

Primary fixture: report 20261123T200039Z.
Alternate source fixture: report 20261123T215554Z, CSR1000v 17.03.06.
"""
import hashlib
import hmac
import ipaddress
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = next(path for path in Path(__file__).resolve().parents
            if (path / 'eigrp/code/eigrp_auth.c').exists())
CODE = ROOT / 'eigrp/code'
FIXTURES = Path(__file__).with_name('fixtures')
SECRET = b'LabSHA256Secret'
SOURCES = {
    'cisco': 'fe80::a8c1:abff:fecf:276a',
    'openeigrp': 'fe80::afad:1d07:ee05:afc6',
    'alternate': 'fe80::12:abcd',
}


def digest(wire, ip_text):
    packet = bytearray(wire)
    packet[2:4] = b'\0\0'
    packet[44:76] = bytes(32)
    return hmac.new(b'\n' + SECRET + ip_text.encode('ascii'), packet,
                    hashlib.sha256).digest()


def test_captured_ipv6_sha256_format_and_key_bytes():
    for role in ('cisco', 'openeigrp', 'alternate'):
        name = ('cisco-sha256-ipv6-alt-hello.bin' if role == 'alternate'
                else f'{role}-sha256-ipv6-hello.bin')
        packet = (FIXTURES / name).read_bytes()
        assert len(packet) == 96
        assert struct.unpack_from('!HHHHII', packet, 20)[:5] == (2, 56, 3, 32, 0)
        assert packet[1] == 5
        source = SOURCES[role]
        compressed = str(ipaddress.ip_address(source))
        assert compressed == source
        actual = packet[44:76]
        assert actual == digest(packet, compressed.upper() if role != 'openeigrp' else compressed)
        assert actual != digest(packet, compressed if role != 'openeigrp' else compressed.upper())
        assert actual != digest(packet, ipaddress.ip_address(source).exploded.upper())
        assert actual != hmac.new(b'\n' + SECRET + ipaddress.ip_address(source).packed,
                                  packet[:2] + bytes(2) + packet[4:44] + bytes(32) + packet[76:],
                                  hashlib.sha256).digest()


def test_portable_c_ipv6_receiver_and_sender_on_captured_packets():
    source = r'''
#include <arpa/inet.h>
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "eigrp_auth.c"

bool eigrp_sys_auth_key_lookup(const char *name, uint32_t *id,
                               char *key, size_t capacity)
{
    (void)name; (void)id; (void)key; (void)capacity;
    return false;
}
bool eigrp_sys_auth_key_accept(const char *name, uint32_t id,
                               char *key, size_t capacity)
{
    (void)name; (void)id; (void)key; (void)capacity;
    return false;
}
void eigrp_log(eigrp_log_level_t level, const char *fmt, ...)
{
    (void)level; (void)fmt;
}
const char *eigrp_intf_name_string(eigrp_intf_t *ei)
{
    return ei->name;
}
static eigrp_stream_t *load(const char *path)
{
    uint8_t buffer[128];
    FILE *f = fopen(path, "rb");
    eigrp_stream_t *s;
    assert(f != NULL);
    assert(fread(buffer, 1, sizeof(buffer), f) == 96);
    assert(feof(f));
    fclose(f);
    s = eigrp_stream_create(sizeof(buffer));
    assert(s != NULL && eigrp_stream_put(s, buffer, 96) == 96);
    assert(eigrp_checksum(s->data, s->endp) == 0);
    return s;
}
static void src_set(eigrp_intf_t *ei, eigrp_nbr_t *nbr, const char *src)
{
    nbr->ei = ei;
    nbr->src.afi = AF_INET6;
    ei->address.address.afi = EIGRP_AFI_IPV6;
    assert(inet_pton(AF_INET6, src, &nbr->src.ip.v6) == 1);
    assert(inet_pton(AF_INET6, src, ei->address.address.bytes) == 1);
}
int main(int argc, char **argv)
{
    eigrp_intf_t ei = {0};
    eigrp_nbr_t nbr = {0};
    char text[INET6_ADDRSTRLEN] = {0};
    eigrp_stream_t *cisco, *oe, *alt;
    uint8_t observed[32];
    struct TLV_SHA256_Authentication_Type *auth;
    assert(argc == 4);
    ei.name = "sha256-ipv6-diagnostic";
    ei.params.auth_type = EIGRP_AUTH_TYPE_SHA256;
    ei.params.auth_password = "LabSHA256Secret";
    cisco = load(argv[1]);
    oe = load(argv[2]);
    src_set(&ei, &nbr, "fe80::a8c1:abff:fecf:276a");
    assert(eigrp_auth_sha256_source(&ei, &nbr, text, sizeof(text)));
    assert(strcmp(text, "FE80::A8C1:ABFF:FECF:276A") == 0);
    auth = (void *)(cisco->data + EIGRP_HEADER_LEN);
    assert(ntohs(auth->auth_type) == EIGRP_AUTH_TYPE_SHA256);
    /* Cisco's zero-sequence Hello is authentic and must be accepted. */
    assert(eigrp_check_sha256_digest(cisco, auth, &nbr,
                                    EIGRP_AUTH_BASIC_HELLO_FLAG) == 1);
    assert(nbr.crypt_seqnum == 0);
    assert(eigrp_auth_discovery_sequence_accept(&nbr, (void *)cisco->data));
    auth->digest[0] ^= 1;
    assert(!eigrp_check_sha256_digest(cisco, auth, &nbr,
                                     EIGRP_AUTH_BASIC_HELLO_FLAG));
    auth->digest[0] ^= 1;
    assert(eigrp_check_sha256_digest(cisco, auth, &nbr,
                                    EIGRP_AUTH_BASIC_HELLO_FLAG) == 1);
    memcpy(observed, auth->digest, sizeof(observed));
    ((struct eigrp_header *)cisco->data)->checksum = 0;
    assert(eigrp_make_sha256_digest(&ei, cisco,
                                   EIGRP_AUTH_BASIC_HELLO_FLAG) == 32);
    auth = (void *)(cisco->data + EIGRP_HEADER_LEN);
    assert(memcmp(observed, auth->digest, sizeof(observed)) == 0);

    /* Cisco's second link-local source uses the same canonicalization. */
    alt = load(argv[3]);
    src_set(&ei, &nbr, "fe80::12:abcd");
    assert(eigrp_auth_sha256_source(&ei, &nbr, text, sizeof(text)));
    assert(strcmp(text, "FE80::12:ABCD") == 0);
    auth = (void *)(alt->data + EIGRP_HEADER_LEN);
    assert(eigrp_check_sha256_digest(alt, auth, &nbr,
                                    EIGRP_AUTH_BASIC_HELLO_FLAG) == 1);
    memcpy(observed, auth->digest, sizeof(observed));
    ((struct eigrp_header *)alt->data)->checksum = 0;
    assert(eigrp_make_sha256_digest(&ei, alt,
                                   EIGRP_AUTH_BASIC_HELLO_FLAG) == 32);
    auth = (void *)(alt->data + EIGRP_HEADER_LEN);
    assert(memcmp(observed, auth->digest, sizeof(observed)) == 0);

    src_set(&ei, &nbr, "fe80::afad:1d07:ee05:afc6");
    nbr.crypt_seqnum = 0;
    auth = (void *)(oe->data + EIGRP_HEADER_LEN);
    /* Previously transmitted lowercase-derived HMACs no longer validate. */
    assert(eigrp_auth_sha256_source(&ei, &nbr, text, sizeof(text)));
    assert(strcmp(text, "FE80::AFAD:1D07:EE05:AFC6") == 0);
    assert(eigrp_check_sha256_digest(oe, auth, &nbr,
                                    EIGRP_AUTH_BASIC_HELLO_FLAG) == 0);

    /* Preserve the unverified keychain profile's prior formatting. */
    ei.params.auth_password = NULL;
    ei.params.auth_keychain = "unverified";
    assert(eigrp_auth_sha256_source(&ei, &nbr, text, sizeof(text)));
    assert(strcmp(text, "fe80::afad:1d07:ee05:afc6") == 0);

    /* IPv4 direct-password source formatting remains unchanged. */
    ei.params.auth_password = "LabSHA256Secret";
    ei.address.address.afi = EIGRP_AFI_IPV4;
    assert(inet_pton(AF_INET, "10.44.53.2", ei.address.address.bytes) == 1);
    nbr.src.afi = AF_INET;
    assert(inet_pton(AF_INET, "10.44.53.2", &nbr.src.ip.v4) == 1);
    assert(eigrp_auth_sha256_source(&ei, &nbr, text, sizeof(text)));
    assert(strcmp(text, "10.44.53.2") == 0);
    eigrp_stream_free(cisco);
    eigrp_stream_free(alt);
    eigrp_stream_free(oe);
    return 0;
}
'''
    with tempfile.TemporaryDirectory() as tmp:
        c = Path(tmp) / 'ipv6.c'
        executable = Path(tmp) / 'ipv6'
        c.write_text(source)
        linker_gc = '-Wl,-dead_strip' if sys.platform == 'darwin' else '-Wl,--gc-sections'
        subprocess.run(['cc', '-std=c11', '-D_POSIX_C_SOURCE=200809L',
                        '-DEIGRP_DISABLE_SNMP', '-Wall', '-Wextra', '-Werror',
                        '-Wno-unused-parameter', '-ffunction-sections', '-fdata-sections',
                        f'-I{CODE}', str(c), str(CODE / 'eigrp_md5.c'),
                        str(CODE / 'eigrp_sha256.c'), str(CODE / 'eigrp_memory.c'),
                        str(CODE / 'eigrp_stream.c'), str(CODE / 'eigrp_checksum.c'),
                        linker_gc, '-pthread', '-o', str(executable)],
                       cwd=ROOT, check=True)
        subprocess.run([str(executable),
                        str(FIXTURES / 'cisco-sha256-ipv6-hello.bin'),
                        str(FIXTURES / 'openeigrp-sha256-ipv6-hello.bin'),
                        str(FIXTURES / 'cisco-sha256-ipv6-alt-hello.bin')],
                       cwd=ROOT, check=True)
