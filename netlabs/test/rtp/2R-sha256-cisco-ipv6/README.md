# OE-05 SHA-09: Cisco IPv6 direct-password SHA256 validation

Baseline: `security-audit`, with the verified IPv4 SHA256 corrections applied.
Reference: CSR1000v IOS XE 17.03.06. This scenario is diagnostic and does not modify production.

## Existing independent packet evidence

The original Stage C capture `uut-20261123T200039Z-4LdUb1nT` records 37 Cisco
IPv6 SHA256 Hellos from `fe80::a8c1:abff:fecf:276a` and 34 OpenEIGRP Hellos
from `fe80::afad:1d07:ee05:afc6`. Using the configured disposable password,
all Cisco HMACs independently match a key of `\n + password + UPPERCASE
compressed IPv6 source text`; all OpenEIGRP HMACs match a key with lowercase
compressed IPv6 source text. The subsequent SHA-09 validation capture `uut-20261123T215554Z-sNSxIU61`
confirms uppercase compressed text for a second Cisco source (`fe80::12:abcd`).
Neither capture alone establishes IPv6 adjacency compatibility.

Two original EIGRP payloads from that PCAP are in
`eigrp/test/packet/fixtures/{cisco,openeigrp}-sha256-ipv6-hello.bin`.
`eigrp/test/packet/test_cisco_sha256_ipv6_diagnostic.py` reconstructs their
HMACs using Python's `hmac`/`hashlib`, executes the actual portable C
`eigrp_check_sha256_digest` and `eigrp_make_sha256_digest` functions, and
verifies Cisco-compatible receive and transmit digests for both captured Cisco
sources. It also checks the previously emitted lowercase OpenEIGRP packet is
rejected and preserves the original IPv4 and unverified keychain formatting.
The positive C test fails against the uncorrected 0.5.34 receiver.

## Live validation

Apply the diagnostic overlay and execute on StormTrooper:

```sh
netlabs/tools/remote-uut.sh --local --scenario 2R-sha256-cisco-ipv6
```

The runner deploys a single native OpenEIGRP/CSR1000v pair. A full-snaplen,
protocol-88 PCAP starts **before** IPv6 authentication is enabled.
The scenario-specific Cisco readiness check requires IPv6 forwarding and
`2001:db8:4473:1::2/64` on GigabitEthernet2. It does not require EIGRP
configuration at deployment time; the driver enables EIGRP only after starting
the capture. This avoids the shared `Lab._wait_ce` gate intended for scenarios
where netlab preconfigures both EIGRP address families.

1. **SHA-09-WIRE:** Configure the same direct password on both IPv6 address
   families. Verify at least two valid captured SHA256 Hellos from each
   source and independently compare compressed uppercase and lowercase
   IPv6 text. Preserve raw TLVs and authentication sequences, including zero.
2. **SHA-09-ALT:** Attempt `ipv6 address FE80::12:ABCD link-local` on Cisco
   GigabitEthernet2 and repeat the packet analysis with the **new observed
   source address**. If IOS rejects it or it is not retained, report BLOCKED;
   do not infer a second-format result from the initial address.
3. **SHA-09-INTEROP:** Change Cisco's password to a distinct disposable value,
   then restore it. Verify matching-password adjacency and reciprocal /128
   loopback routes, INIT UPDATEs, route-bearing UPDATEs, RTP ACKs, neighbor and
   route withdrawal on mismatch, and recovery. Report BLOCKED for mismatch/
   recovery if the starting authenticated adjacency never forms.

The restored direct password and Cisco's alternate link-local configuration
may continue until the disposable topology is torn down. The runner owns
teardown. The test does not install a development workaround on Cisco or
modify OpenEIGRP's on-wire authentication behavior.

**Observed on uncorrected 0.5.34:** SHA-09-WIRE PASS, SHA-09-ALT PASS,
SHA-09-INTEROP BLOCKED. With the IPv6 direct-password canonicalization fix,
SHA-09-WIRE should identify both implementations as uppercase and the scenario
must independently establish complete Cisco adjacency, RTP, routes, password
mismatch, and recovery. A corrected build is not considered Cisco-compatible
until all three objectives pass on StormTrooper.

## Artifacts

`cisco-sha256-ipv6.pcap` (raw original), `sha256-ipv6-wire.json` (per-phase
raw TLVs, source addresses, key IDs, sequences, checksums, candidate HMACs,
INIT/route UPDATEs, and ACK counts), `report.json`, `*-config.log`,
`*-neighbors.log`, `*-rib.log`, `*-topology.log`, `*-logging.log`,
`cisco-version-before-auth.log`, and per-router Docker logs.

The independent packet parser is local to this scenario so it is available
when `remote-uut.sh --scenario` stages **only this scenario directory**, not
other Stage C cases.

The test does not establish receive-side SHA256 keychain semantics. The
validated IPv4 direct-password behavior must remain unchanged.
