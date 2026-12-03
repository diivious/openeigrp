#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Verify Cisco SHA256 zero-sequence packets with the portable receiver.

Fixtures: CSR1000v IOS XE 17.03.06, 2R-sha256-cisco, 2026-11-23,
10.44.53.2, direct password LabSHA256Secret (test credential).
"""

from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'eigrp' / 'code').is_dir())
CODE = ROOT / 'eigrp' / 'code'
FIXTURES = Path(__file__).with_name('fixtures')


def test_cisco_sha256_hello_init_zero_sequence():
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
void eigrp_log(eigrp_log_level_t level, const char *format, ...)
{
    (void)level; (void)format;
}
const char *eigrp_intf_name_string(eigrp_intf_t *ei)
{
    return ei->name;
}
static eigrp_stream_t *load(const char *path, size_t expected)
{
    uint8_t wire[128];
    FILE *f = fopen(path, "rb");
    eigrp_stream_t *stream;
    assert(f);
    assert(fread(wire, 1, sizeof(wire), f) == expected);
    assert(feof(f));
    fclose(f);
    stream = eigrp_stream_create(sizeof(wire));
    assert(stream);
    assert(eigrp_stream_put(stream, wire, expected) == expected);
    assert(eigrp_checksum(stream->data, stream->endp) == 0);
    return stream;
}
static bool check(eigrp_stream_t *s, eigrp_nbr_t *nbr)
{
    struct TLV_SHA256_Authentication_Type *auth =
        (void *)(s->data + EIGRP_HEADER_LEN);
    return eigrp_check_sha256_digest(s, auth, nbr,
                                   EIGRP_AUTH_UPDATE_FLAG) != 0;
}
static void sign(eigrp_stream_t *s, eigrp_intf_t *ei, uint32_t sequence)
{
    struct eigrp_header *header = (void *)s->data;
    struct TLV_SHA256_Authentication_Type *auth =
        (void *)(s->data + EIGRP_HEADER_LEN);
    auth->key_sequence = htonl(sequence);
    header->checksum = 0;
    memset(auth->digest, 0, sizeof(auth->digest));
    assert(eigrp_make_sha256_digest(ei, s, EIGRP_AUTH_BASIC_HELLO_FLAG) == 32);
    header->checksum = htons(eigrp_checksum(s->data, s->endp));
}
int main(int argc, char **argv)
{
    eigrp_intf_t ei = {0};
    eigrp_nbr_t nbr = {0};
    eigrp_stream_t *hello, *init;
    struct eigrp_header *header;
    struct TLV_SHA256_Authentication_Type *auth;
    uint8_t saved;

    assert(argc == 3);
    ei.name = "cisco-sha256";
    ei.params.auth_type = EIGRP_AUTH_TYPE_SHA256;
    ei.params.auth_password = "LabSHA256Secret";
    ei.address.address.afi = EIGRP_AFI_IPV4;
    assert(inet_pton(AF_INET, "10.44.53.2", ei.address.address.bytes) == 1);
    nbr.ei = &ei;
    nbr.src.afi = AF_INET;
    assert(inet_pton(AF_INET, "10.44.53.2", &nbr.src.ip.v4) == 1);

    hello = load(argv[1], 96);
    init = load(argv[2], 76);
    header = (void *)hello->data;
    auth = (void *)(hello->data + EIGRP_HEADER_LEN);
    assert(header->opcode == EIGRP_OPC_HELLO);
    assert(ntohs(auth->type) == EIGRP_TLV_AUTH);
    assert(ntohs(auth->length) == EIGRP_AUTH_SHA256_TLV_SIZE);
    assert(ntohs(auth->auth_type) == EIGRP_AUTH_TYPE_SHA256);
    assert(ntohl(auth->key_id) == 0 && auth->key_sequence == 0);

    /* The actual captured Cisco HMAC and zero-sequence discovery must pass. */
    assert(check(hello, &nbr));
    assert(nbr.crypt_seqnum == 0);
    assert(eigrp_auth_discovery_sequence_accept(&nbr, header));
    assert(check(hello, &nbr));

    header = (void *)init->data;
    auth = (void *)(init->data + EIGRP_HEADER_LEN);
    assert(header->opcode == EIGRP_OPC_UPDATE);
    assert(ntohl(header->flags) & EIGRP_INIT_FLAG);
    assert(ntohl(header->sequence) == 1);
    assert(auth->key_sequence == 0);
    assert(check(init, &nbr));
    assert(nbr.crypt_seqnum == 0);

    /* Incorrect secret and tampering fail, even in the zero profile. */
    ei.params.auth_password = "wrong-password";
    assert(!check(hello, &nbr));
    assert(!check(init, &nbr));
    ei.params.auth_password = "LabSHA256Secret";
    saved = auth->digest[0];
    auth->digest[0] ^= 1;
    assert(!check(init, &nbr));
    assert(nbr.crypt_seqnum == 0);
    auth->digest[0] = saved;
    assert(check(init, &nbr));

    /* Keychain-only SHA256 is unverified and retains its old zero rule. */
    ei.params.auth_password = NULL;
    ei.params.auth_keychain = "unverified-keychain";
    assert(!check(init, &nbr));
    assert(!eigrp_auth_discovery_sequence_accept(&nbr,
                                                (void *)init->data));
    ei.params.auth_keychain = NULL;
    ei.params.auth_password = "LabSHA256Secret";

    /* Locally signed nonzero peers retain replay protection. */
    sign(hello, &ei, 10);
    assert(check(hello, &nbr));
    assert(ntohl(nbr.crypt_seqnum) == 10);
    assert(!check(hello, &nbr));
    sign(hello, &ei, 9);
    assert(!check(hello, &nbr));
    sign(hello, &ei, 11);
    assert(check(hello, &nbr));
    assert(ntohl(nbr.crypt_seqnum) == 11);

    /* A nonzero peer cannot revert to Cisco's replayable zero profile. */
    assert(!check(init, &nbr));
    assert(!eigrp_auth_discovery_sequence_accept(&nbr,
                                                (void *)init->data));
    assert(ntohl(nbr.crypt_seqnum) == 11);

    /* Initial sequence may use the upper half of the 32-bit space. */
    nbr.crypt_seqnum = 0;
    sign(hello, &ei, UINT32_MAX);
    assert(check(hello, &nbr));
    sign(hello, &ei, 1);
    assert(check(hello, &nbr));
    assert(ntohl(nbr.crypt_seqnum) == 1);

    eigrp_stream_free(hello);
    eigrp_stream_free(init);
    return 0;
}
'''
    linker_gc = '-Wl,-dead_strip' if sys.platform == 'darwin' else '-Wl,--gc-sections'
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / 'cisco_sha256_zero.c'
        binary = Path(tmp) / 'cisco_sha256_zero'
        src.write_text(source)
        subprocess.run([
            'cc', '-std=c11', '-D_POSIX_C_SOURCE=200809L',
            '-DEIGRP_DISABLE_SNMP', '-Wall', '-Wextra', '-Werror',
            '-Wno-unused-parameter', '-ffunction-sections', '-fdata-sections',
            f'-I{CODE}', str(src), str(CODE / 'eigrp_md5.c'),
            str(CODE / 'eigrp_sha256.c'), str(CODE / 'eigrp_memory.c'),
            str(CODE / 'eigrp_stream.c'), str(CODE / 'eigrp_checksum.c'),
            linker_gc, '-pthread', '-o', str(binary),
        ], check=True, cwd=ROOT)
        subprocess.run([
            str(binary), str(FIXTURES / 'cisco-sha256-zero-hello.bin'),
            str(FIXTURES / 'cisco-sha256-zero-init.bin'),
        ], check=True, cwd=ROOT)
