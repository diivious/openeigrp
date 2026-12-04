# Cisco SHA256 keychain control (KC-01 and KC-02)

This is a two-CSR1000v test against IOS XE 17.03.06. There is no OpenEIGRP
router and no OpenEIGRP image under test. Run without `--local`:

```sh
netlabs/tools/remote-uut.sh --scenario 2R-sha256-keychain-cisco
```

The original 16-phase scenario exceeded the StormTrooper 1500-second limit
repeatedly. Its independent negative and recovery experiments have since been
implemented as four bounded Cisco-to-Cisco scenarios and successfully run:

| Objective | Live scenario |
| --- | --- |
| KC-03 wrong secret and recovery | `2R-sha256-keychain-cisco-secret` |
| KC-04 unaccepted key and recovery | `2R-sha256-keychain-cisco-key-id` |
| KC-05 accept lifetime and recovery | `2R-sha256-keychain-cisco-accept` |
| KC-06 key 17 to 18 rollover and RTP | `2R-sha256-keychain-cisco-roll` |

**This control tests only KC-01 and KC-02.** It does not report success for
KC-03 through KC-06; those still need their own real tests, not an assumed
PASS from the control. Run them individually, without `--local`.

## Required control evidence

- **KC-01, direct-password SHA256:** Both routers establish authenticated
  adjacency, exchange their Loopback0 routes, send route-carrying UPDATEs with
  key ID zero, and ACK the UPDATEs. All SHA256 packets in the direct window
  must match the independently calculated Cisco HMAC and have valid checksums.
- **KC-02, matching keychain SHA256:** Both routers retain SHA256 mode and
  keychain `OE05C2C`. After attaching matching key 17, each originates a fresh
  Loopback100 route. Both neighbors and the new learned routes must be present,
  and key-17 UPDATEs from each router must be acknowledged. All SHA256 packets
  in the matching window must match Cisco's independently reconstructed HMAC.

The correct IPv4 Cisco key derivation is based on the actual CSR1000v captures:

```
keychain_secret + newline + direct_password + source_ipv4_text
```

Authentication verification uses `netlabs/common/cisco_sha256_keychain_derive.py`
and the original raw PCAP. The driver reports a FAIL if a digest, checksum,
key ID, UPDATE/ACK, route, adjacency or retained configuration requirement
fails. Configuration/capture errors cannot produce PASS.

The control retains full per-router PCAPs, separate phase timestamps,
independently verified digest evidence, relevant Cisco configuration, keychain,
neighbor/RIB and traffic CLI snapshots, and `report.json`.

The executable regression tests in `netlabs/test/rtp/test_sha256_keychain_cisco.py`
replay an excerpt from Cisco run `uut-20261203T164708Z-VlqmubHf` and inject
negative cases. That run confirmed KC-01/02 packet behavior but was killed
by the remote timeout before completing the obsolete combined scenario.
The shortened live control itself still requires a fresh StormTrooper run.
