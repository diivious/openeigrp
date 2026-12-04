# OE-05 KC-04: Cisco SHA256 keychain (key-id)

Cisco-only diagnostic for IOS XE 17.03.06. It first establishes authenticated
key-ID-17 adjacency and bidirectional route installation, then conducts only
KC-04 to stay within StormTrooper's fixed 25-minute scenario limit.

Run:

```sh
netlabs/tools/remote-uut.sh --scenario 2R-sha256-keychain-cisco-key-id
```

Capture begins before enabling EIGRP. Preserve original PCAPs, both Cisco
configurations, keychain/neighbor/RIB snapshots, raw TLV and digest-candidate
analysis, CLI rejection reports, and phase windows. HMAC hypotheses are not
assertions about the Cisco keychain algorithm. Negative tests require observed
receive-side rejection and subsequent recovery. All cases require a verified
matching key-ID-17 control in the same run.

## Limitations

These runs are independent: they do not share router state. KC-06 is a
configuration-driven send-key rollover rather than a timer-triggered event.
The independent keychain digest derivation is still unresolved unless the PCAP
matches a tested candidate. A peer becoming unreachable during IOS
configuration does not by itself prove key-ID/secret/expiry rejection; confirm
sustained receiver behavior and the Cisco authentication logs.

The Cisco-only scenario needs no OpenEIGRP image or `--local`.
