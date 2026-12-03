# OE-05 Stage C: Cisco SHA256 keychain and IPv6 diagnostics

Baseline: `security-audit` with the validated OE-05 Stage A corrections.
Reference: Cisco CSR1000v, IOS XE 17.03.06. This overlay contains **only**
StormTrooper diagnostic code and offline tests. **No EIGRP implementation changes.**

Run from the OpenEIGRP repository root:

```sh
netlabs/tools/remote-uut.sh --local --scenario 2R-sha256-cisco-stage-c
```

`--local` selects the running local-development image rather than an unrelated
published release. The native runner performs deployment, crash recovery,
packet-capture cleanup, containerlab teardown, and report retrieval.

The topology is a single OpenEIGRP-FRR router (`oe`) and a CSR1000v (`csr`),
with separate IPv4 and IPv6 transit addresses and loopbacks. Netlab provisions
addressing **without EIGRP**. The driver starts a continuous, full-snaplen
protocol-88 PCAP on `oe` `eth1` before enabling authentication. The validated
IPv4 direct-password SHA256 setup is a positive control, including neighbors,
RIB installation, two authenticated Cisco Hellos, checksum and independently
reproduced HMAC. Without that control, no Stage C interpretation is made.

## Probe sequence

| Case | Cisco-side experiment | What can actually be proved |
| --- | --- | --- |
| SHA-05 | Add `key chain OE05SHA`, key ID 17 with distinct secret, then `authentication key-chain OE05SHA` while retaining the direct SHA256 password | Whether IOS accepts and retains both commands; emitted auth algorithm, ID, sequence, and whether HMAC matches direct versus chain secret |
| SHA-06 | Remove the direct SHA256 mode, retain the keychain | Whether IOS emits a keychain SHA256 profile, an MD5 profile, unauthenticated traffic, or no usable traffic |
| SHA-07 | **Restore SHA256 mode after SHA-06**, add key 18, configure overlapping send/accept lifetimes, then expire key 17's send lifetime | Retained SHA256/keychain configuration and captured transmit key-ID change. This is configuration-driven, not a timed rollover or receive-key acceptance proof |
| SHA-08 | With SHA256 still enabled, expire key 18's accept lifetime | Whether transmitted SHA256/key ID changes; receive-key acceptance or invalid-ID rejection requires an authenticated Cisco receiving peer or controlled injection |
| SHA-09 | Enable direct-password IPv6 SHA256 on both routers, independently of the IPv4 keychain | Both directions' source-address text/HMAC evidence, adjacency, and installed /128 routes. Keep any Cisco/OpenEIGRP source-text mismatch visible as a failed interoperability test |

Each IPv4 keychain probe is a separate interval of at least 18 seconds. Its
configuration commands and immediate IOS running configuration are retained.
The driver records both accepted and rejected CLI commands. CLI acceptance
is **never** counted as proof of SHA256 keychain wire behavior. Every IOS key
is a disposable lab key. The keychain's secrets deliberately differ from the
direct-password secret, so a matching HMAC identifies which one was actually
used in an observed packet.

The configured lifetimes use absolute dates (Jan 2020 onward and expired Jan
2000); the IOS clock is saved. Their actual applicability must be checked
against that captured clock and the retained configuration. No scheduled,
wall-clock-driven key rollover is claimed. **SHA-06 disables SHA256 mode**;
SHA-07 must re-enable it before lifetime probes. A lifetime probe without both
retained `authentication mode hmac-sha-256` and `authentication key-chain`
remains `BLOCKED` rather than claiming keychain behavior. Captured key IDs
cannot by themselves establish receive acceptance.

## Evidence and interpretation

* `cisco-sha256-stage-c.pcap` is the immutable original Cisco/OpenEIGRP capture,
  including header-only RTP ACKs and any IPv6 traffic.
* `sha256-stage-c-wire.json` has every Cisco-authored protocol-88 packet,
  authentication TLV bytes, TLV length, algorithm ID, key ID, cryptographic
  sequence **including zero**, checksum state, and independent HMAC candidates
  for the direct password and both keychain secrets. The `openeigrp_ipv6_wire`
  section independently checks OpenEIGRP-originated IPv6 packets. IPv6
  candidates include compressed/expanded, uppercase/lowercase and binary
  source-address forms, using the actual link-local addresses from each router.
* `report.json` includes SHA-05 through SHA-09 status, phase timestamps,
  control HMAC evidence, keychain classification, IPv6 route checks and the
  Cisco image identity.
* `cisco-config-attempts.json` and `sha*-ce-config.log` retain IOS syntax
  rejections and the **actual retained configuration** for every phase.
* `cisco-version-before-auth.log`, `cisco-clock.log`, `cisco-cli.log`,
  `*-neighbors.log`, `*-rib.log`, `*-topology.log`, `*-logging.log`, and Docker
  logs retain neighbor, topology, RIB, failure and recovery evidence.

`PASS` denotes a successfully completed **diagnostic objective**, not an
assertion that SHA256 keychains are supported. Read `finding` and the captured
fields. `MD5_KEYCHAIN_WIRE` is positive evidence of MD5, **not** SHA256.
`SHA256_KEYCHAIN_KEY_CANDIDATE` means matching SHA256 packets have been
captured but send/accept semantics remain unproven. For that case, SHA-07/08
are deliberately `BLOCKED` pending a Cisco receive-side experiment, and the
full scenario returns nonzero. `NOT_APPLICABLE_NO_SHA256_KEYCHAIN_WIRE` means
the SHA256 rollover/receive question is not applicable to the **observed**
keychain profile; it does not prove all releases lack this feature.

The first live Stage C capture (`uut-20261123T182250Z-fyzuR9U1`) established:
SHA-05 emitted SHA256 with key ID 17 but the digest matched none of the tested
key inputs; SHA-06 emitted no authentication TLVs; SHA-07/08 accidentally
remained in SHA256-disabled mode; SHA-09 included **37 Cisco Hellos** matching
an uppercase textual IPv6 source and **34 OpenEIGRP Hellos** matching a
lowercase textual IPv6 source. IOS logged authentication mismatch, and no IPv6
adjacency formed. The IPv6 difference is a concrete interoperability issue;
this diagnostic overlay does not modify production authentication handling.

The next two live Stage C captures (`uut-20261123T192930Z-TYruaecP` and
`uut-20261123T194120Z-ycbGs12J`) confirm the restored SHA256 mode: SHA-07
transmits key ID 17 before key 17's send lifetime expires and key ID 18
thereafter (four authenticated Hellos per window). This is verified Cisco
**transmit-key selection**, not a verified receive-key acceptance or an
automatic clock-driven rollover. SHA-08 still transmits four authenticated
SHA256 Hellos using key ID 18 after its accept lifetime expires. These
observations do not establish acceptance of incoming packets using that key.

The earlier SHA-08 `SHA256_MODE_NOT_RETAINED` diagnosis was caused by the
harness reading `sha08-config-ce-config.log`; the driver actually saves the
configuration after mutation as `sha08-after-config-ce-config.log`. The
correction checks the real snapshot and retains the receive-side `BLOCKED`
classification, rather than inventing an acceptance result. Stage C is still
incomplete without a Cisco SHA256 receiving peer, and SHA-09 still fails on
the independently verified IPv6 source-text case mismatch.

For SHA-09, `IPV6_SOURCE_TEXT_CASE_MISMATCH` requires independently reproduced
Cisco uppercase and OpenEIGRP lowercase HMACs in the same IPv6 phase, plus
failed adjacency. A direct-password HMAC match alone never establishes
interoperability. This phase will remain `FAIL` on the current OpenEIGRP
implementation until a separately reviewed production correction is tested.

**Out-of-scope until Cisco packets justify it:** changes to SHA256 key ID,
receive selection, keychain priority, lifetime handling, replay protection,
MD5 behavior, or production authentication source files. A future production
fix requires a separate executable unit test, YAML UUT and regression review.

## Offline tests

```sh
python3 -m unittest discover -s netlabs/test/rtp -p test_sha256_stage_c.py -v
```

These offline PCAP tests exercise parser/checksum/HMAC calculations and
classification gates, not Cisco execution. Run the live StormTrooper scenario
to establish any Cisco profile or interoperability conclusion.
