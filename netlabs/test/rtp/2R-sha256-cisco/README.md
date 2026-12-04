# OE-05: Cisco SHA256 direct-password diagnostic (Stage A)

**Baseline:** `security-audit` (the supplied baseline ZIP).
**Cisco:** CSR1000v IOS XE 17.03.06 on StormTrooper.
**Scope:** SHA-01 through SHA-04. The five SHA-05 through SHA-09 keychain/IPv6
questions are **not tested by this scenario**. No production code changes.

From the OpenEIGRP repository root, build and select the current branch image:

```sh
make all
netlabs/tools/remote-uut.sh --local --scenario 2R-sha256-cisco
```

`--local` is important for comparing the supplied `security-audit` implementation.
Without it, the runner selects the installed published OpenEIGRP image and the
results are **not evidence about the branch**. The remote runner stages the
scenario, pins the image, runs the offline regressions first, deploys via
netlab, tears down containers, and retrieves artifacts. Do not run `driver.py`
on your workstation; StormTrooper's native runner supplies privileges and
containerlab cleanup.

A disposable secret `LabSHA256Secret` is configured under named IPv4 EIGRP
AS 4473 on Cisco `GigabitEthernet2` and OpenEIGRP `eth1`. There is no keychain.
Netlab first configures the transit /30 and loopbacks with EIGRP disabled.
Packet capture starts in the OpenEIGRP `eth1` namespace **before** the first
SHA256 EIGRP configuration command. Both routers must establish neighbors,
exchange bidirectional authenticated Hellos and INIT/EOT UPDATEs with RTP ACKs,
and install distinct `/32` routes added after convergence.

Cisco's password is then changed to `LabSHA256Mismatch`. After observing the
loss of **both** adjacencies and remote RIB entries, the original password is
restored. The scenario verifies both peers and routes return and each router
transmits new authenticated Hellos. A single continuous PCAP spans all phases,
with wall-clock boundaries recorded in `report.json`. Failure leaves the PCAP
available for investigation; it does not silently mark recovery successful.

## Artifacts

* `cisco-openeigrp-sha256.pcap`: original full-snaplen protocol-88 traffic,
  including header-only ACKs. Do not replace with a JSON reconstruction.
* `sha256-packets.json`: independent raw TLV byte/offset/length extraction,
  checksum status, key IDs, authentication sequences (including zero), HMAC
  input bytes and digest-hypothesis matches for **both** senders using the
  original known secret. No packet with missing/unknown auth is invented.
* `cisco-mismatch-digest.json`: independent analysis of Cisco traffic using
  the temporary wrong password. Its digest results must be interpreted only
  inside the mismatch phase recorded in `report.json`.
* `report.json`: per-objective `PASS`, `FAIL` or `BLOCKED` (SHA-04 may have an
  `assessment: INCONCLUSIVE` qualifier)
  results; capture boundaries, image, CLI/RIB outcomes and a wire summary.
* `cisco-version-before-auth.log`, `pre-auth-*`, `matching-neighbors-*`,
  `matching-routes-*`, `mismatched-*`, `recovered-*`, `final-*`: snapshots of
  running config, neighbors, topology, RIB, debug/logs, and traffic counters.
* `oe-container.log`, `cisco-container.log`, `*-docker-state.json`,
  `docker-stats.log`, `*-cli.log` and the tcpdump log: error/boot/teardown evidence.

**Sensitive test data:** raw configuration and `open_text_key_hex` intentionally
contain a disposable laboratory password. Do not supply production secrets or
publish these report archives unchanged.

## Offline digest inspection

From the extracted report location, or any other **original** classic PCAP:

```sh
python3 netlabs/test/rtp/2R-sha256-cisco/sha256_wire.py \
  /path/to/cisco-openeigrp-sha256.pcap \
  --password LabSHA256Secret \
  --source 10.44.53.2 \
  --output /tmp/sha256-cisco-analysis.json
```

The analyzer uses Python `hmac` and `hashlib`, not OpenEIGRP's `eigrp_auth.c`
or its SHA256 implementation. It tests key derivations with textual/binary
source IP and different separators, full/header-and-auth/auth-onward scope,
and zero/retained checksum variants. All SHA256 authentication TLV fields and
raw bytes are retained. The OpenEIGRP implementation's current candidate is
`open-text/zero-checksum/full`: key bytes are `b"\\n" + password + ASCII(source
IP)`; digest and EIGRP checksum are zeroed in the authenticated byte stream.
This is a **hypothesis**, not an assertion about Cisco.

If SHA-01 cannot establish adjacency, SHA-02 and SHA-03 are reported as BLOCKED,
not as independently failed. `report.json` retains partial independently verified
Cisco digest evidence in `digest.packet_counts` and
`digest.matching_hypotheses_by_type`, even when no route-bearing UPDATE can
be captured. A missing route phase is reported explicitly rather than raising
a dictionary lookup exception. The OpenEIGRP traffic snapshot uses the
native `show eigrp address-family ipv4 4473 traffic` command.

`SHA-04` passes only if **one identical independently calculated HMAC profile**
matches Cisco-authored Hello, INIT and ordinary UPDATE traffic, with verified
EIGRP checksums. Missing matches produce `FAIL` with `assessment: INCONCLUSIVE`, not
invented Cisco semantics. The analyzer does not reject a zero authentication sequence and
does not assume key ID zero. The `SHA-01/02/03` gates use adjacency/RIB state
**and** phase-correlated protocol-88 packet evidence; they do not rely solely
on CLI output. A header-only ACK is usable as RTP acknowledgement but never
counted as an authenticated Hello.

## Limits

This exercise does not determine Cisco's SHA256 keychain precedence, receive
key selection, key rollover, lifetime handling, or IPv6 source-address
encoding. A successful matched digest does not itself establish protection
against replay or correct lifetime behavior. These questions need separate
Cisco-generated captures (SHA-05 through SHA-09) before any production change.

Offline unit tests (which **do not run IOS or netlab**) are:

```sh
python3 -m unittest discover -s netlabs/test/rtp -p 'test_sha256_cisco.py' -v
```

Before interpreting a production result, verify that `report.json` shows the
expected **development image** used for the `security-audit` branch, and retain
the immutable raw PCAP. Existing StormTrooper teardown remains responsible for
preserving infrastructure cleanup evidence.
