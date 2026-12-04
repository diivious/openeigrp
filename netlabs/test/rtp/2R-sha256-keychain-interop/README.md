# OE-05: Cisco/OpenEIGRP SHA256 keychain interoperability

Cisco CSR1000v IOS XE 17.03.06 and current development OpenEIGRP.

Run from the repository root:

```sh
make all
netlabs/tools/remote-uut.sh --local --scenario 2R-sha256-keychain-interop
```

This scenario provisions one Cisco and one OpenEIGRP router with a shared
named-mode HMAC-SHA256 direct password and keychain `OE05SHA`, key ID 17.
Capture starts **before** authentication is enabled. The four required
objectives are:

- `KC-OE-01`: neighbors, INIT/EOT, reliable UPDATE/ACK and reciprocal routes.
- `KC-OE-02`: direct-password mismatch while the keychain remains configured;
  both neighbors and learned routes must be absent after hold-time fallback.
- `KC-OE-03`: restore the direct password; both neighbors and routes recover.
- `KC-OE-04`: independently verify key-ID-17 HMACs from both routers in the
  original captured packets, including Hellos and UPDATEs.

The scenario records original PCAP, packet analysis, Cisco version and config,
interface state, neighbor/RIB/topology snapshots, logs, and the four objective
results. A reported `PASS` without matching HMACs is not accepted.

**Unverified:** this first live scenario does not exercise OpenEIGRP's
key-ID-18 send/accept rollover, timed send/accept lifetimes, or IPv6 keychain
HMACs. Those behaviors have portable C regression coverage (with host-key
lookup/accept mocks) and Cisco-to-Cisco capture evidence, but require a
separate OpenEIGRP/Cisco live rollover scenario before broad interoperability
is claimed. The test never changes production authentication semantics.
