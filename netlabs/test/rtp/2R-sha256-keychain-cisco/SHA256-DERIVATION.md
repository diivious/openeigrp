# OE-05 Cisco SHA256 keychain digest reconstruction

**Status: Verified from Cisco captures; diagnostic-only.**

- Baseline: `security-audit`, with existing OE-05 work installed.
- Reference: CSR1000v, IOS XE 17.03.06, two-Cisco testing.
- Experiments: KC-05 `uut-20261202T201456Z-Dmmz5va4` and KC-06
  `uut-20261202T204119Z-3WmWEd49`.
- Authentication configuration: `authentication mode hmac-sha-256
  LabSHA256Secret`, `authentication key-chain OE05C2C`.
- Key 17: `LabSHA256Key17`; key 18: `LabSHA256Key18`.
- No production EIGRP code is changed by this diagnostic.

## Independently verified Cisco computation

For Cisco's observed IPv4 keychain profile:

```python
key = keychain_key_string + b'\n' + sha256_direct_password + source_ipv4_text
packet = bytearray(received_eigrp_payload)
packet[2:4] = b'\x00\x00'             # EIGRP checksum
packet[auth_digest_start:auth_digest_start + 32] = bytes(32)
verified_digest = hmac.digest(key, packet, 'sha256')
```

This is *not* the direct-only key (`b'\n' + password + source_text`). The
keychain secret is prepended **before the newline**, not concatenated after
the SHA password. For these experiments, the source address is ASCII
`10.44.53.1` or `10.44.53.2`. The key ID is transmitted in the authentication
TLV and authenticated as packet data. It selects the keychain string; no
additional key-ID-dependent derivation is needed to reproduce the captures.
The cryptographic sequence field is zero in the observed packets.

The authentication TLV remains 56 bytes: type 3 (HMAC-SHA256), 32-byte
digest, four-byte key ID, four-byte sequence, and eight zero reserved bytes.
Cisco bare RTP ACKs have no authentication TLV and are not inputs to this
calculation.

## Original capture verification

The independent `netlabs/common/cisco_sha256_keychain_derive.py` reopens the
original PCAP files, parses the Ethernet, IPv4, EIGRP and Authentication TLV
headers, reconstructs the HMAC input and compares the full 32-byte digest
using Python's standard-library HMAC. It does **not** read the previously
produced `csr*-sha256-packets.json` output.

| Source | Key | HELLO | UPDATE | Total |
| --- | ---: | ---: | ---: | ---: |
| CSR1 (`10.44.53.1`) | 17 | 125 | 43 | 168 |
| CSR1 (`10.44.53.1`) | 18 | 97 | 2 | 99 |
| CSR2 (`10.44.53.2`) | 17 | 134 | 11 | 145 |
| CSR2 (`10.44.53.2`) | 18 | 79 | 2 | 81 |
| **Total** | | **435** | **58** | **493** |

All **493/493** digests match, with zero invalid EIGRP checksums. These
counts use **one** capture point in each run to avoid counting the same
transit packet twice. Rechecking the counterpart `csr2-*.pcap` files also
matches all 493 transit packets but does not constitute another independent
493-packet experiment.

Original PCAP SHA256 fingerprints:

| Run | File | SHA256 |
| --- | --- | --- |
| KC-05 | `csr1-sha256-keychain.pcap` | `3d642f750d6cb514eb0eca18d807242423f109da05183525d89f7cca568977e8` |
| KC-05 | `csr2-sha256-keychain.pcap` | `21dde227cb018ded6907b213abf177dd9a252d83dafcb350cbab030638ea739a` |
| KC-06 | `csr1-sha256-keychain.pcap` | `8aea5e42735b71370ee2ed6ecf9f775793ef681a3128e7404778a1454a8a4116` |
| KC-06 | `csr2-sha256-keychain.pcap` | `29725e97510f08d63d21124cb6639cfff5af813d8a1324f2ff2347beee5370b4` |

### Reproduce

Create an untracked, local JSON file with disposable laboratory credentials:

```json
{
  "password": "LabSHA256Secret",
  "keys": {"17": "LabSHA256Key17", "18": "LabSHA256Key18"}
}
```

Run from repository root (substitute paths to the original unmodified PCAPs):

```sh
python3 netlabs/common/cisco_sha256_keychain_derive.py \
  --config /tmp/oe05-cisco-lab-keys.json \
  --pcap /path/to/KC-05/csr1-sha256-keychain.pcap \
  --pcap /path/to/KC-06/csr1-sha256-keychain.pcap \
  --output /tmp/oe05-keychain-derivation.json
python3 -m pytest -q netlabs/test/rtp/test_sha256_keychain_derive.py
```

The tool exits with status 1 for an incorrect HMAC, missing key, or a PCAP
without any authenticated packets. It prints no password or keychain secret.
Only disposable credentials are appropriate for this diagnostic.

### Captured regression fixture

`sha256-keychain-vectors.pcap` contains **eight unchanged Ethernet frames**
extracted from KC-06 `csr1-sha256-keychain.pcap`. The PCAP record headers,
timestamps and raw frames were preserved. It is a reduced executable test
fixture, **not** an original unmodified full-length capture. Its SHA256 is:

`b739b75722baf26773becc81563c2b356c90daf5bbf77240c6fe9036c3b26670`

Record numbers from the original KC-06 PCAP:

| Source | Key | HELLO record | UPDATE record |
| --- | --- | ---: | ---: |
| `10.44.53.1` | 17 | 2 | 10 |
| `10.44.53.2` | 17 | 7 | 9 |
| `10.44.53.1` | 18 | 103 | 197 |
| `10.44.53.2` | 18 | 140 | 199 |

## Limits and engineering implications

This formula is **verified for the sampled Cisco IOS XE 17.03.06 IPv4
keychain configuration**. IPv6 *direct-password* SHA256 is separately verified
but **IPv6 keychain-specific** HMAC formatting has not been captured. Type-7
password encodings, other IOS releases, QUERY/REPLY packet categories and
automatic lifetime-driven rollover also remain unverified.

Before implementing OpenEIGRP SHA256 keychain support, ensure that:

- Transmit selects the keychain **send** key and puts its ID on the wire.
- Receive selects the exact ID's eligible **accept** key; no send-key fallback.
- Both direct password and keychain secret contribute to the HMAC key exactly
  as above for the verified IPv4 profile.
- All packet types using the profile remain authenticated; the existing
  Cisco-compatible bare RTP ACK exception stays narrowly constrained.
- Credential changes, timer lifetimes, rollover and Goodbye ordering are
  validated against Cisco, and existing direct-password behavior is preserved.

The formula itself can be implemented portably, but **this overlay contains
only diagnostics and executable tests**, not an implementation change.

## December 3, 2026: independent verification against four new live runs

The original **unchanged** single-interface `csr1-sha256-keychain.pcap`
files from these four Cisco-to-Cisco StormTrooper sessions are preserved in
`netlabs/test/rtp/fixtures/sha256-cisco-keychain-20261203/`.

| Test | Report ID suffix | Authenticated frames | Normal-secret HMAC matches | Alternative-secret HMAC matches |
| --- | --- | ---: | ---: | ---: |
| KC-05 receive accept lifetime | `mjnFpoYr` | 243 | 243 | 0 |
| KC-04 unknown receive key ID | `KnKkn8VC` | 242 | 242 | 0 |
| KC-06 17/18 rollover and RTP | `RBl10g9B` | 262 | 262 | 0 |
| KC-03 wrong-secret recovery | `rYTCySwv` | 201 | 163 | 38 |
| **Total** | | **948** | **910** | **38** |

The 38 KC-03 frames are Cisco CSR2 Hellos transmitted while its key 17
secret was deliberately changed to `LabSHA256Wrong17`. Every one matches
when that alternate secret is used in the **same** derived HMAC formula.
They do not match the normally configured `LabSHA256Key17`, as expected.
There are **zero unexplained digests** across all four captures.

These are captured authenticated frames, not counts of independent
transactions. The original PCAPs include retransmissions and packets from
both peers observed at one capture point, so both endpoints' captures are
not added together. SHA256 authentication and EIGRP checksum verification
can succeed on a packet that Cisco still correctly rejects because its key
ID is not accepted or its accept lifetime is expired.

Original PCAP fingerprints (SHA256):

| Test | SHA256 of preserved PCAP |
| --- | --- |
| KC-05 | `fc45d88ecab0b9e9c385dec49b744136e53e8d36b526b817bd5bba357c6d355f` |
| KC-04 | `4d315a81b5ca19e04fed81e4cd5390841bf21138177b9eed17db0a3852bb68f6` |
| KC-06 | `e409b2f66c50690b911ea38a899ebffe07a5900257a968f002ba7783a5e8d446` |
| KC-03 | `e16cb5d30dfb026a31a288ad1be9961bacda7fff696488b7864e230d3a2e0cf8` |

Reproduce against preserved packets using the existing independent
`cisco_sha256_keychain_derive.py` analyzer. For example:

```sh
python3 -m pytest -q \
  netlabs/test/rtp/test_sha256_keychain_derive.py \
  netlabs/test/rtp/test_sha256_keychain_c2c_captures.py
```

The new captured-PCAP regression test validates both Cisco sources, key IDs
17 and 18, authenticated HELLO and UPDATE packets, the accept-lifetime
control, key-ID mismatch, and the deliberate wrong-secret negative phase.
It uses raw captured protocol-88 frames, not diagnostic JSON or synthetic
packets. It makes **no** production authentication changes.

For reproducible independent verification of the positive rollover capture:

```sh
cat > /tmp/oe05-sha256-lab.json <<'JSON'
{"password":"LabSHA256Secret", "keys":{"17":"LabSHA256Key17", "18":"LabSHA256Key18"}}
JSON
python3 netlabs/common/cisco_sha256_keychain_derive.py \
  --config /tmp/oe05-sha256-lab.json \
  --pcap netlabs/test/rtp/fixtures/sha256-cisco-keychain-20261203/kc06-rollover.pcap \
  --output /tmp/oe05-sha256-rollover.json
```

**Scope:** Observed Cisco IOS XE 17.03.06 IPv4 advanced keychain profile.
No claim is made about the IPv6 keychain-specific profile, other IOS
versions, or automatic clock-driven rollover. The earlier direct-password
IPv4 and IPv6 verification is separate.
