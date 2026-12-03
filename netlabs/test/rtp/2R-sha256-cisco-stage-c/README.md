# Cisco SHA256 Stage C: keychain transmit and IPv6 direct authentication

Baseline: `security-audit`. Reference: Cisco CSR1000v IOS XE 17.03.06.
The scenario uses one Cisco router and one OpenEIGRP-FRR router. It does not
modify the EIGRP implementation.

Run from the repository root with the OpenEIGRP build under test:

```sh
netlabs/tools/remote-uut.sh --local --scenario 2R-sha256-cisco-stage-c
```

## Required objectives

| Case | Test | PASS requires |
| ---- | ---- | ------------- |
| SHA-05 | Cisco direct SHA256 password plus keychain (key ID 17) | Cisco retains both settings; at least two captured SHA256 packets use key 17, have valid checksums, and match the independently reconstructed Cisco keychain HMAC for the configured password, key secret, and IPv4 source |
| SHA-06 | Remove SHA256 authentication mode, retain keychain | Cisco retains the keychain but not SHA256 mode; at least two captured packets have valid checksums and no authentication TLV |
| SHA-09 | Direct-password SHA256 IPv6 | Cisco and OpenEIGRP packets independently match the known direct-password HMAC, both routers form adjacency, and both install the peer's /128 route |

A failed required observation returns `FAIL`. Missing capture or prerequisite
information can return `BLOCKED`, which also makes the scenario fail. No
objective passes because another test previously passed, and no expected
failure is converted into a PASS.

The initial IPv4 direct-password adjacency, RIB, packet checksum, and HMAC
checks are prerequisites. Capture starts before enabling EIGRP. The report
retains the original PCAP, Cisco configuration, keychain CLI attempts, router
logs, packet details, and individual objective results. The analyzer verifies
keychain SHA256 using the independent Cisco formula established from the
successful Cisco-to-Cisco captures:

```text
HMAC key = keychain secret + newline + direct password + IPv4 source text
HMAC message = EIGRP packet with header checksum and auth digest zeroed
```

This Stage C scenario does **not** test SHA256 keychain receive acceptance or
rollover. Those objectives have separate Cisco-to-Cisco tests using two Cisco
receivers and must remain independently runnable:

```sh
netlabs/tools/remote-uut.sh --scenario 2R-sha256-keychain-cisco-accept
netlabs/tools/remote-uut.sh --scenario 2R-sha256-keychain-cisco-roll
netlabs/tools/remote-uut.sh --scenario 2R-sha256-keychain-cisco-key-id
netlabs/tools/remote-uut.sh --scenario 2R-sha256-keychain-cisco-secret
```

Their results must not be substituted for OpenEIGRP's own advanced-keychain
interop testing. An independent Cisco/OpenEIGRP keychain scenario is required
to establish that the portable implementation accepts and transmits Cisco's
advanced profile.

## Offline regression

```sh
/usr/bin/python3 -m pytest -q netlabs/test/rtp/test_sha256_stage_c.py
```

This exercises synthetic packet bytes, checksum/HMAC validation, fail-closed
classifications, isolated staging, and result generation. Live Cisco behavior
must be verified with the StormTrooper command above.
