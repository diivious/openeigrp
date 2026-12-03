# OE-05: Cisco SHA256 keychain receive-profile qualification

This is a **diagnostic-only**, **Cisco-to-Cisco** experiment for IOS XE
17.03.06. No OpenEIGRP router participates, and no production EIGRP
implementation is modified. The authoritative data are the original packets
and the two Cisco routers' independently captured configuration, neighbor,
route, and log state.

Run from the repository root after applying the overlay:

```sh
netlabs/tools/remote-uut.sh --local --scenario 2R-sha256-keychain-cisco
```

The native `2R-md5-cisco` lab provides the two-CSR1000v, serial IOS
configuration, `netlab up --no-config`, capture-before-authentication, and
runner-owned teardown conventions. The host must have enough memory for **two
CSR1000v instances** and working noninteractive `sudo nsenter` access to
`tcpdump`. Only disposable laboratory secrets are used.

## Phases and evidence

Every phase is separately timestamped. The driver opens **two original PCAPs**
(one per CSR dataplane namespace) before enabling authentication. It saves
`phase-windows.json`, `cisco-config-attempts.json`, both Cisco versions, image
identity, CLI transcripts, running configurations, `show key chain`, clocks,
neighbor state, topology, EIGRP RIB, packet counters, logs, and full raw
Authentication TLV bytes.

| Objective | Required evidence |
| --- | --- |
| KC-01 | Both routers exchange valid direct-password SHA256 Hello/INIT/route UPDATE and route ACK, independently reproduce the direct HMAC, establish neighbors, and install newly originated routes |
| KC-02 | Add matching key 17 and direct-password + keychain on **both** routers; demonstrate key ID 17 in each direction, neighbors and reciprocal installed routes, and fresh route UPDATE/ACK. Record separately whether changing only one direct password changes adjacency, then restore it |
| KC-03 | Change **only CSR2 key 17's secret**; observe rejected adjacency and learned-route withdrawal, then restore the secret and recover both routers |
| KC-04 | Configure CSR2 to send key 18 while CSR1 sends key 17, while CSR2 continues accepting key 17; verify CSR1 rejects its unknown key ID 18, then restore key 17 and recover |
| KC-05 | Expire CSR2's key-17 **accept lifetime** while leaving send lifetime active. Verify CSR2 rejects inbound key 17 and withdraws the route while still *sending* key 17, then restore accept lifetime and recover. The remote CSR may temporarily retain a one-sided neighbor during the negative test |
| KC-06 | Configure both keys with overlapping accept lifetimes, expire key-17 **send** lifetime first on CSR1 and then CSR2, inspect key-ID changes and neighbor continuity, originate *new* routes and require route UPDATE/ACK and RIB installation after switching to key 18 |

**KC-06 is a configuration-driven key transition, not proof of spontaneous
clock-triggered rollover.** The test uses explicit past/present lifetime
values, retains `show clock`, and does not modify the clock on either router.
The keychain-mode configuration is verified in the retained running config.

## Interpretation rules

A result is a `PASS` only when all required packet and router-state gates are
satisfied. `BLOCKED` means a prerequisite was not reached or evidence was not
collected. An IOS CLI command rejection is saved as such, never converted into
a claim that the corresponding wire feature is unsupported.

A successful Cisco-to-Cisco adjacency proves a functional receive path **for
the tested configuration**; it does **not** identify Cisco's HMAC key
derivation. `sha256_wire.py` and `keychain_wire.py` independently reconstruct
several explicitly named HMAC-key and digest-input candidates from captured
bytes. **An unexplained HMAC is reported as unexplained**, without assigning a
new key formula. Key ID zero and nonzero values, authentication sequence zero,
header-only ACKs, checksum and digest coverage are recorded exactly as sent.

The initial control tests the already established direct-password SHA256
profile; subsequent phases test the keychain-influenced profile. Capture
windows must not be merged, since a Hello sent before a key change cannot
prove the subsequent receive policy.

### Artifacts

- `csr1-sha256-keychain.pcap`, `csr2-sha256-keychain.pcap`: unmodified captures
- `csr1-sha256-packets.json`, `csr2-sha256-packets.json`: independent decode and candidate HMAC matches
- `phase-windows.json`: actual capture-window time boundaries and peer/RIB outcomes
- `*-csr*-config.log`, `*-csr*-keychain.log`, `*-csr*-neighbors.log`, `*-csr*-rib.log`: observed router state for each phase
- `cisco-config-attempts.json`, `csr1-cli.log`, `csr2-cli.log`: rejected and accepted IOS commands
- `report.json`: KC-01 through KC-06 results, explicit blocked phases and digest evidence

The raw packet fixture `cisco-key17-hello.bin` comes from Cisco's prior
`uut-20261123T200039Z-4LdUb1nT` Stage C capture (record 28). It confirms the
SHA256 TLV, key ID 17 and a digest **not** explained by the previously tested
single-secret constructions. No synthetic packet is substituted for a live
Cisco result.

## Remaining after this investigation

If key 17 forms Cisco-to-Cisco adjacency but the HMAC remains unexplained,
additional cryptographic input experiments are needed before any OpenEIGRP
production implementation. Calendar-based send/accept rollover and exact
replay acceptance also remain separate experiments unless supported by packet
and receive-side evidence. Direct-password IPv4 and IPv6 compatibility must
be preserved unchanged.

## Two-CSR execution duration and partial evidence

The first Cisco-to-Cisco run, `uut-20261124T002748Z-VuKPQUEG`, ended at
the remote runner's 25-minute limit (`driver_exit_code=124`). This was a
**driver timeout**, not a completed keychain-protocol failure. Five of the
sixteen phase windows were captured: direct-password control, route exchange,
matching keychain, matching-keychain route exchange, and direct-password
mismatch with the keychain attached. Both routers established neighbors and
installed reciprocal routes with key ID 17, then withdrew them when one
direct password was changed. The remaining receive and rollover experiments
were not reached. No end-to-end keychain HMAC derivation was established.

The initial driver opened a separate IOS SSH session for every state query,
route lookup, and configuration operation, which consumed much of the runner
budget. The updated driver reuses one IOS session per router across those
operations, drops and reconnects a failed session using existing retry rules,
and closes sessions during cleanup. It retains the same phase dwell times,
state assertions, original PCAPs, and per-phase CLI snapshots.
`phase-windows.json` now includes `snapshot_seconds` for each completed
phase. This is a diagnostic transport optimization, not an EIGRP behavior
change; live execution after the optimization is still required.

## StormTrooper bounded experiments

The original all-in-one driver remains available as an archival experiment, but
its 16 sequential phases have exceeded the runner's 1500-second limit twice
(`uut-20261124T002748Z-VuKPQUEG` and `uut-20261124T010120Z-61eN2Yfj`).
SSH reuse alone did not make it viable. Avoid rerunning the all-in-one scenario
for receive-side qualification until the runtime and management transport are
independently stabilized.

Instead run each independently staged, capture-before-authentication scenario:

```
netlabs/tools/remote-uut.sh --local --scenario 2R-sha256-keychain-cisco-secret
netlabs/tools/remote-uut.sh --local --scenario 2R-sha256-keychain-cisco-key-id
netlabs/tools/remote-uut.sh --local --scenario 2R-sha256-keychain-cisco-accept
netlabs/tools/remote-uut.sh --local --scenario 2R-sha256-keychain-cisco-roll
```

Each run provisions two CSR1000v routers, proves a fresh matching key-ID-17
adjacency and bidirectional route exchange, records Cisco PCAPs and CLI state,
and then tests only KC-03, KC-04, KC-05, or KC-06, respectively. KC-01/02
remain supported by the prior original captures; these four runs do not claim
new direct-password precedence evidence. The scenario driver writes its phase
windows incrementally and does not require any OpenEIGRP image changes.

These reduced scenarios have passed offline regression tests, **not** live
StormTrooper execution. The 25-minute runner limit remains in force. A
per-scenario timeout means incomplete evidence, never a protocol PASS.
