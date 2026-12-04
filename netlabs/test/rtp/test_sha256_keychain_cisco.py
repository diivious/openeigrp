#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Executable Cisco-to-Cisco SHA256 diagnostic and packet-boundary regressions."""
import hashlib
import hmac
import importlib.util
import ipaddress
import json
from pathlib import Path
import struct
import sys

import pytest
import yaml

ROOT = Path(__file__).parent / '2R-sha256-keychain-cisco'
sys.path.insert(0, str(ROOT))
import keychain_wire as kw
import sha256_wire as wire
spec = importlib.util.spec_from_file_location('c2c_sha256_driver', ROOT / 'driver.py')
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


def fixture():
    return yaml.safe_load((ROOT / 'scenario.yaml').read_text())


def topology():
    return yaml.safe_load((ROOT / 'topology.yml').read_text())


def packet(src, *, dest='224.0.0.10', keyid=17, secret='LabSHA256Key17',
           seq=0, opcode=5, rtp=0, ack=0, route=False, tamper=False):
    tail = struct.pack('!HH', 0x0102, 4) if route else b''
    auth = struct.pack('!HHHHII', 2, 56, 3, 32, keyid, seq) + b'\0' * 40
    raw = bytearray(struct.pack('!BBHIIIHH', 2, opcode, 0, 0, rtp, ack, 0, 4473) + auth + tail)
    target = hmac.new(b'\n' + secret.encode() + src.encode(), raw, hashlib.sha256).digest()
    raw[44:76] = target
    raw[2:4] = struct.pack('!H', wire.checksum(bytes(raw)))
    if tamper:
        raw[-1] ^= 1
    return bytes(raw)


def pcap(path, packets):
    data = bytearray(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
    for sec, src, dst, payload in packets:
        ip = bytearray(20)
        ip[0] = 0x45
        struct.pack_into('!H', ip, 2, 20 + len(payload))
        ip[8] = 1
        ip[9] = 88
        ip[12:16] = ipaddress.IPv4Address(src).packed
        ip[16:20] = ipaddress.IPv4Address(dst).packed
        frame = bytes(ip) + payload
        data += struct.pack('<IIII', sec, 0, len(frame), len(frame)) + frame
    path.write_bytes(data)


def test_scenario_is_two_cisco_and_auth_configuration_is_delayed():
    driver.validate(fixture(), topology())
    assert all(node['device'] == 'csr' for node in topology()['nodes'].values())
    assert all('config' not in node for node in topology()['nodes'].values())
    assert driver.CASES == ('KC-01', 'KC-02')


def test_reject_unsupported_topology():
    item = topology()
    item['nodes']['csr2']['device'] = 'frr'
    with pytest.raises(AssertionError, match='Cisco'):
        driver.validate(fixture(), item)


def test_independent_full_packet_hmac_and_zero_sequence():
    p = packet('10.44.53.1', seq=0)
    item = kw.inspect_packet(p, '10.44.53.1', '224.0.0.10', 10, 1,
                             {'key17': 'LabSHA256Key17', 'direct': 'LabSHA256Secret'})
    assert item['checksum_ok']
    assert item['auth']['auth_sequence'] == 0
    assert item['auth']['key_id'] == 17
    assert item['auth']['tlv_length'] == 56
    assert {'secret': 'key17', 'key': 'newline-secret-source',
            'input': 'zero-checksum/full'} in item['auth']['candidate_matches']
    assert not any(m['secret'] == 'direct' for m in item['auth']['candidate_matches'])


def test_tampering_is_detected_not_marked_valid():
    good = packet('10.44.53.1')
    bad = bytearray(good)
    bad[-1] ^= 2
    item = kw.inspect_packet(bytes(bad), '10.44.53.1', '224.0.0.10', 0, 1,
                             {'key17': 'LabSHA256Key17'})
    assert not item['checksum_ok']
    assert not item['auth']['candidate_matches']


def test_real_cisco_sha256_keychain_packet_is_retained_even_if_digest_unknown():
    raw = (ROOT / 'cisco-key17-hello.bin').read_bytes()
    item = kw.inspect_packet(raw, '10.44.53.2', '224.0.0.10', 0, 28,
               {'direct': 'LabSHA256Secret', 'key17': 'LabSHA256Key17'})
    assert item['checksum_ok']
    assert item['opcode'] == 'HELLO'
    assert item['auth']['key_id'] == 17
    assert item['auth']['auth_sequence'] == 0
    assert item['auth']['sha256_shape']
    assert item['auth']['candidate_matches'] == []  # Do not invent derivation.


def test_pcap_both_sources_and_time_window_separation(tmp_path):
    path = tmp_path / 'raw.pcap'
    pcap(path, [(1, '10.44.53.1', '224.0.0.10', packet('10.44.53.1')),
                (2, '10.44.53.2', '224.0.0.10', packet('10.44.53.2', keyid=18,
                                                          secret='LabSHA256Key18')),
                (20, '10.44.53.1', '224.0.0.10', packet('10.44.53.1', keyid=18,
                                                          secret='LabSHA256Key18'))])
    items = kw.analyze(path, {'key17': 'LabSHA256Key17', 'key18': 'LabSHA256Key18'},
                       {'10.44.53.1', '10.44.53.2'})
    first = kw.window(items, {'10.44.53.1', '10.44.53.2'}, 0, 10)
    second = kw.window(items, {'10.44.53.1', '10.44.53.2'}, 10, 30)
    assert first['10.44.53.1']['key_ids'] == {'17': 1}
    assert first['10.44.53.2']['key_ids'] == {'18': 1}
    assert second['10.44.53.1']['key_ids'] == {'18': 1}
    assert sum(s['authenticated_sha256'] for s in second.values()) == 1


def test_multicast_route_update_ack_correlation(tmp_path):
    path = tmp_path / 'rtp.pcap'
    pcap(path, [(1, '10.44.53.1', '224.0.0.10', packet('10.44.53.1',
                            opcode=1, rtp=11, route=True, keyid=18,
                            secret='LabSHA256Key18')),
                (2, '10.44.53.2', '10.44.53.1', packet('10.44.53.2',
                            ack=11, keyid=18, secret='LabSHA256Key18'))])
    items = kw.analyze(path, {'key18': 'LabSHA256Key18'},
                       {'10.44.53.1', '10.44.53.2'})
    assert kw.route_acks(items, '10.44.53.1', '10.44.53.2', 0, 10,
                         expected_key=18) == {'route_updates': 1,
                                               'acknowledged': 1, 'sequences': [11]}
    assert kw.route_acks(items, '10.44.53.1', '10.44.53.2', 0, 1.5,
                         expected_key=18)['acknowledged'] == 0


def test_malformed_pcap_fails_not_silently_empty(tmp_path):
    path = tmp_path / 'broken.pcap'
    path.write_bytes(b'not a pcap')
    with pytest.raises(ValueError):
        kw.analyze(path, {'direct': 'LabSHA256Secret'}, {'10.44.53.1'})


def test_capture_failure_reports_blocked_not_success(tmp_path, monkeypatch):
    monkeypatch.setattr(driver, 'require_packet_access', lambda: (_ for _ in ()).throw(
                        driver.CapturePrerequisiteError('capture denied')))
    rc = driver.main(['--scenario', str(ROOT / 'scenario.yaml'),
                      '--topology', str(ROOT / 'topology.yml'),
                      '--artifacts', str(tmp_path)])
    report = json.loads((tmp_path / 'report.json').read_text())
    assert rc == 1
    assert all(v['status'] == 'BLOCKED' for v in report['objectives'].values())


def test_assessment_never_claims_unrun_receive_trials(tmp_path):
    spec = fixture()
    report = {'objectives': {}}
    # No actual windows/capture; even a manually supplied direct profile cannot
    # be turned into a keychain receive PASS without the later phases.
    driver.assess(report, [], {}, spec, configs={}, digests={})
    assert all(v['status'] != 'PASS' for v in report['objectives'].values())


def test_experiment_failure_does_not_advance_phases(tmp_path, monkeypatch):
    class FakeLab:
        def direct(self, node):
            raise RuntimeError('Cisco config rejected')
        def snapshot(self, phase):
            (tmp_path / f'{phase}-snapshot').write_text('attempted')
        def save(self, name, data):
            (tmp_path / name).write_text(str(data))
    monkeypatch.setattr(driver.time, 'sleep', lambda *_: None)
    exp = driver.Experiment(FakeLab(), {'objectives': {}}, fixture())
    exp.execute()
    assert list(exp.windows) == ['direct']
    assert exp.windows['direct']['error'] == 'Cisco config rejected'


CONTROL = Path(__file__).parent / 'fixtures/csr1000v-sha256-direct-keychain-control.pcap'
CONTROL_META = Path(__file__).parent / 'fixtures/csr1000v-sha256-direct-keychain-control.json'


def actual_evidence():
    cfg = fixture()
    meta = json.loads(CONTROL_META.read_text())
    sources = {cfg['nodes'][n]['address'] for n in driver.NODES}
    records = kw.analyze(CONTROL, {'direct': cfg['password'],
                         'key17': cfg['keys'][17]}, sources)
    digest = driver.digest_evidence(CONTROL, meta['windows'], cfg)
    configs = {tuple(key.split('-', 1)): value for key, value in meta['configs'].items()}
    return records, meta['windows'], configs, digest


def assessed():
    records, windows, configs, digest = actual_evidence()
    report = {'objectives': {}}
    driver.assess(report, records, windows, fixture(), configs=configs,
                  digests=digest)
    return report, records, windows, configs, digest


def test_captured_cisco_control_passes_both_strict_objectives():
    report, *_ = assessed()
    assert {k: v['status'] for k, v in report['objectives'].items()} == \
           {'KC-01': 'PASS', 'KC-02': 'PASS'}
    for phase in ('direct', 'matching'):
        for node in driver.NODES:
            acks = report['route_acks'][phase][node]
            assert acks['route_updates'] >= 1
            assert acks['acknowledged'] >= 1


def test_capture_reports_independent_hmac_errors():
    from copy import deepcopy
    report, records, windows, configs, digest = assessed()
    tampered = deepcopy(digest)
    tampered['matching']['10.44.53.1']['bad'] += 1
    failed = {'objectives': {}}
    driver.assess(failed, records, windows, fixture(), configs=configs,
                  digests=tampered)
    assert failed['objectives']['KC-02']['status'] == 'FAIL'
    assert failed['objectives']['KC-01']['status'] == 'PASS'


def test_bad_hmac_with_recomputed_checksum_is_rejected():
    import cisco_sha256_keychain_derive as derive
    keychain = fixture()
    raw = None
    source = None
    for entry in derive.pcap_packets(CONTROL):
        check = derive.verify(entry['packet'], entry['source'], keychain['password'],
                              {'17': keychain['keys'][17], '18': keychain['keys'][18]})
        if check.get('key_id') == 17 and check.get('valid'):
            raw = bytearray(entry['packet'])
            source = entry['source']
            break
    assert raw is not None
    # Corrupt the keyed digest and repair the ordinary (unkeyed) checksum.
    raw[44] ^= 0x01
    raw[2:4] = b'\0\0'
    struct.pack_into('!H', raw, 2, wire.checksum(bytes(raw)))
    verified = derive.verify(bytes(raw), source, keychain['password'],
                              {'17': keychain['keys'][17]})
    assert verified['checksum_ok']
    assert not verified['valid']


def test_missing_route_ack_fails_without_masking_other_control():
    report, records, windows, configs, digest = assessed()
    matching = windows['matching']
    # Remove the received RTP ACKs from the matching window, not UPDATEs.
    records = [r for r in records if not (matching['start'] <= r['timestamp'] <= matching['end']
               and r.get('ack', 0))]
    failed = {'objectives': {}}
    driver.assess(failed, records, windows, fixture(), configs=configs,
                  digests=digest)
    assert failed['objectives']['KC-01']['status'] == 'PASS'
    assert failed['objectives']['KC-02']['status'] == 'FAIL'


def test_missing_rib_fails_even_with_valid_packets():
    from copy import deepcopy
    report, records, windows, configs, digest = assessed()
    windows = deepcopy(windows)
    windows['matching']['observed_routes']['csr2'] = False
    failed = {'objectives': {}}
    driver.assess(failed, records, windows, fixture(), configs=configs,
                  digests=digest)
    assert failed['objectives']['KC-02']['status'] == 'FAIL'


def test_missing_keychain_configuration_cannot_pass():
    report, records, windows, configs, digest = assessed()
    configs = dict(configs)
    configs[('matching', 'csr2')] = 'authentication mode hmac-sha-256 0 LabSHA256Secret'
    failed = {'objectives': {}}
    driver.assess(failed, records, windows, fixture(), configs=configs,
                  digests=digest)
    assert failed['objectives']['KC-02']['status'] == 'FAIL'


def test_missing_capture_or_phase_cannot_pass():
    report, records, windows, configs, digest = assessed()
    without_phase = {'objectives': {}}
    driver.assess(without_phase, records, {'direct': windows['direct']}, fixture(),
                  configs=configs, digests={'direct': digest['direct']})
    assert without_phase['objectives']['KC-01']['status'] == 'PASS'
    assert without_phase['objectives']['KC-02']['status'] == 'FAIL'
    without_digest = {'objectives': {}}
    driver.assess(without_digest, records, windows, fixture(),
                  configs=configs, digests={})
    assert all(v['status'] == 'FAIL' for v in without_digest['objectives'].values())


def test_control_is_bounded_to_two_phases(tmp_path, monkeypatch):
    actions = []
    class FakeLab:
        def direct(self, node):
            actions.append(('direct', node))
        def attach(self, node):
            actions.append(('attach', node))
        def add_route(self, node, number):
            actions.append(('route', node, number))
        def state(self, field):
            actions.append(('state', field))
            return {'peers': {'csr1': True, 'csr2': True},
                    'routes': {'csr1': True, 'csr2': True}}
        def wait(self, reader, predicate, **kwargs):
            value = reader()
            assert predicate(value)
            return value
        def snapshot(self, name):
            (tmp_path / f'{name}-snapshot.log').write_text('captured')
        def save(self, name, text):
            (tmp_path / name).write_text(str(text))
    monkeypatch.setattr(driver.time, 'sleep', lambda *_: None)
    exp = driver.Experiment(FakeLab(), {'objectives': {}}, fixture())
    exp.execute()
    assert tuple(exp.windows) == ('direct', 'matching')
    assert actions.count(('state', 'router_id')) == 1
    assert actions.count(('state', 'advertised')) == 1
    assert actions.count(('route', 'csr1', 100)) == 1
    assert actions.count(('route', 'csr2', 100)) == 1


def test_ios_cli_session_reused_across_poll_config_and_snapshot(tmp_path, monkeypatch):
    opened = []

    class FakeCisco:
        def __init__(self, host, log_file):
            self.host = host
            self.commands = []
            self.closed = False
            opened.append(self)

        def __enter__(self):
            return self

        def run(self, cmd):
            self.commands.append(cmd)
            return f'{cmd}\ncsr#'

        def configure(self, lines):
            self.commands += list(lines)

        def __exit__(self, *_):
            self.closed = True

    monkeypatch.setattr(driver, 'Cisco', FakeCisco)
    lab = driver.Lab(ROOT / 'topology.yml', tmp_path, fixture())
    lab.addresses = {'csr1': '192.0.2.1', 'csr2': '192.0.2.2'}
    assert lab.cli('csr1', 'show version')
    assert lab.cli('csr1', 'show ip eigrp neighbors')
    lab.config('csr1', ['router eigrp SHAKEYTEST'])
    lab.snapshot('shared-session')
    lab.snapshot('second-snapshot')
    assert len(opened) == 2, 'one IOS SSH connection per router, not per command'
    assert sum(s.host == '192.0.2.1' for s in opened) == 1
    assert all(len(s.commands) >= 10 for s in opened)
    assert (tmp_path / 'shared-session-csr1-config.log').is_file()
    lab.close()
    assert all(s.closed for s in opened)
    assert lab.sessions == {}


def test_failed_ios_session_is_closed_and_reopened(tmp_path, monkeypatch):
    opened = []

    class FakeCisco:
        def __init__(self, host, log_file):
            self.closed = False
            opened.append(self)

        def __enter__(self):
            return self

        def run(self, cmd):
            if self is opened[0]:
                raise RuntimeError('Cisco SSH terminated: simulated connection drop')
            return 'Cisco IOS ready'

        def __exit__(self, *_):
            self.closed = True

    monkeypatch.setattr(driver, 'Cisco', FakeCisco)
    monkeypatch.setattr(driver.time, 'sleep', lambda *_: None)
    lab = driver.Lab(ROOT / 'topology.yml', tmp_path, fixture())
    lab.addresses = {'csr1': '192.0.2.1', 'csr2': '192.0.2.2'}
    assert lab.cli('csr1', 'show version') == 'Cisco IOS ready'
    assert opened[0].closed
    assert len(opened) == 2
    assert lab.cli('csr1', 'show version') == 'Cisco IOS ready'
    assert len(opened) == 2
    assert (tmp_path / 'csr1-ssh-retries.log').is_file()
    lab.close()
    assert opened[1].closed


def test_cleanup_closes_ios_sessions_even_if_deploy_fails(tmp_path):
    events = []

    class FakeLab:
        artifacts = tmp_path
        attempts = {}

        def deploy(self):
            raise RuntimeError('two-router deployment failed')

        def collect_logs(self):
            events.append('logs')

        def close(self):
            events.append('close')

    report = {'objectives': {}}
    assert not driver.execute(FakeLab(), report, fixture())
    assert events == ['logs', 'close']
    assert report['error'] == 'two-router deployment failed'
    assert all(report['objectives'][c]['status'] == 'BLOCKED' for c in driver.CASES)


def test_phase_records_snapshot_cost(tmp_path, monkeypatch):
    monkeypatch.setattr(driver.time, 'sleep', lambda *_: None)

    class FakeLab:
        def save(self, name, data):
            (tmp_path / name).write_text(str(data))

        def snapshot(self, name):
            (tmp_path / f'{name}-snapshot').write_text('captured')

        def state(self, route_field):
            return {'peers': {'csr1': True, 'csr2': True},
                    'routes': {'csr1': True, 'csr2': True}}

        def wait(self, reader, predicate, **kwargs):
            out = reader()
            assert predicate(out)
            return out

    exp = driver.Experiment(FakeLab(), {'objectives': {}}, fixture())
    assert exp.phase('control', lambda: None, route_field='router_id')
    item = json.loads((tmp_path / 'phase-windows.json').read_text())['control']
    assert item['snapshot_seconds'] >= 0
    assert item['end'] >= item['settled'] >= item['start']


if __name__ == '__main__':
    raise SystemExit(pytest.main([__file__, '-q']))
