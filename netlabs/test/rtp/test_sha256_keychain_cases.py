#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Executable offline checks for bounded Cisco SHA256 keychain experiments."""
import hashlib
import hmac
import ipaddress
import json
import pathlib
import struct
import sys
import tempfile
from types import SimpleNamespace

import pytest
import yaml

NETLABS = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(NETLABS / 'common'))
import cisco_sha256_keychain_cases as c2c
import cisco_sha256_keychain_wire as keywire
import cisco_sha256_wire as wire


def scenario(case):
    name = f'2R-sha256-keychain-cisco-{c2c.CASES[case]}'
    path = pathlib.Path(__file__).parent / name
    return path, yaml.safe_load((path / 'scenario.yaml').read_text()), \
           yaml.safe_load((path / 'topology.yml').read_text())


def build_packet(src, keyid=17, secret='LabSHA256Key17', seq=0, route=False):
    tail = struct.pack('!HH', 0x0102, 4) if route else b''
    auth = struct.pack('!HHHHII', 2, 56, 3, 32, keyid, seq) + bytes(40)
    packet = bytearray(struct.pack('!BBHIIIHH', 2, 5 if not route else 1, 0, 0,
                                   11 if route else 0, 0, 0, 4473) + auth + tail)
    key = b'\n' + secret.encode() + src.encode()
    packet[44:76] = hmac.new(key, packet, hashlib.sha256).digest()
    packet[2:4] = struct.pack('!H', wire.checksum(bytes(packet)))
    return bytes(packet)


def make_pcap(path, samples):
    data = bytearray(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
    for sec, src, dst, packet in samples:
        ip = bytearray(20)
        ip[0] = 0x45
        struct.pack_into('!H', ip, 2, 20 + len(packet))
        ip[8:10] = (1, 88)
        ip[12:16] = ipaddress.IPv4Address(src).packed
        ip[16:20] = ipaddress.IPv4Address(dst).packed
        frame = bytes(ip) + packet
        data += struct.pack('<IIII', sec, 0, len(frame), len(frame)) + frame
    path.write_bytes(data)


@pytest.mark.parametrize('case', list(c2c.CASES))
def test_standalone_case_declarations(case):
    path, spec, topology = scenario(case)
    c2c.validate(spec, topology, path.name)
    assert (path / 'driver.py').is_file()
    assert 'config' not in topology['nodes']['csr1']
    assert spec['probe_seconds'] >= 8


def test_bad_topology_cannot_be_silently_substituted():
    path, spec, topo = scenario('KC-04')
    topo['nodes']['csr2']['device'] = 'frr'
    with pytest.raises(AssertionError, match='CSR1000v'):
        c2c.validate(spec, topo, path.name)


def test_deploy_allows_full_cisco_boot_timeout(tmp_path, monkeypatch):
    path, spec, _ = scenario('KC-03')
    lab = c2c.Lab(path / 'topology.yml', tmp_path, spec)
    monkeypatch.setattr(c2c.shutil, 'which', lambda name: '/usr/bin/sshpass')

    def command(argv, **kwargs):
        if argv[:3] == ['docker', 'image', 'inspect']:
            return json.dumps([{'Id': 'sha256:test'}])
        assert argv == ['netlab', 'up', '--no-config']
        return 'two CSR containers started (VMs still booting)'

    monkeypatch.setattr(c2c, 'command', command)
    monkeypatch.setattr(lab, 'mgmt', lambda node: '192.168.121.101' if node == 'csr1'
                        else '192.168.121.102')
    calls = []

    def slow_boot(node, action, *, seconds=90):
        calls.append((node, seconds))
        if seconds < 450:
            raise RuntimeError('Cisco SSH terminated: No route to host')
        return 'Cisco IOS Software, Version 17.03.06'

    monkeypatch.setattr(lab, 'operation', slow_boot)
    monkeypatch.setattr(lab, 'config', lambda label, node, lines: calls.append((node, label)))
    monkeypatch.setattr(lab, 'wait', lambda *a, **kw:
                        pytest.fail('deployment used a nested short-deadline CLI wait'))
    assert lab.deploy() == 'sha256:test'
    assert calls[:2] == [('csr1', 450), ('csr2', 450)]
    for node in c2c.NODES:
        assert 'Cisco IOS' in (tmp_path / f'{node}-version.log').read_text()
        assert any(call == (node, f'{node}-interface') for call in calls)


def test_deploy_refuses_non_ios_ready_response(tmp_path, monkeypatch):
    path, spec, _ = scenario('KC-03')
    lab = c2c.Lab(path / 'topology.yml', tmp_path, spec)
    monkeypatch.setattr(c2c.shutil, 'which', lambda name: '/usr/bin/sshpass')
    monkeypatch.setattr(c2c, 'command', lambda argv, **kwargs:
                        json.dumps([{'Id': 'sha256:test'}])
                        if argv[:3] == ['docker', 'image', 'inspect'] else 'deployed')
    monkeypatch.setattr(lab, 'mgmt', lambda node: '192.168.121.101')
    monkeypatch.setattr(lab, 'operation', lambda *a, **kw: 'router still loading')
    configured = []
    monkeypatch.setattr(lab, 'config', lambda *a: configured.append(a))
    with pytest.raises(AssertionError, match='IOS version not available'):
        lab.deploy()
    assert not configured


def test_cisco_startup_operation_retries_past_ninety_seconds(tmp_path, monkeypatch):
    path, spec, _ = scenario('KC-04')
    lab = c2c.Lab(path / 'topology.yml', tmp_path, spec)
    lab.addresses = {'csr1': '192.168.121.101'}
    clock = {'now': 0}
    attempts = []

    class SlowCisco:
        def __init__(self, host, log):
            assert host == '192.168.121.101'
        def __enter__(self):
            clock['now'] += 26
            attempts.append(clock['now'])
            if clock['now'] < 150:
                raise RuntimeError('Cisco SSH terminated: No route to host')
            return self
        def run(self, cmd):
            assert cmd == 'show version'
            return 'Cisco IOS Software, Version 17.03.06'
        def __exit__(self, *args):
            pass

    with monkeypatch.context() as patched:
        patched.setattr(c2c, 'Cisco', SlowCisco)
        patched.setattr(c2c.time, 'monotonic', lambda: clock['now'])
        patched.setattr(c2c.time, 'sleep', lambda duration:
                        clock.__setitem__('now', clock['now'] + duration))
        output = lab.operation('csr1', lambda router: router.run('show version'),
                               seconds=450)
        lab.close()
    assert 'Cisco IOS' in output
    assert attempts[-1] > 90
    assert len(attempts) >= 6
    assert 'No route to host' in (tmp_path / 'csr1-ssh-retries.log').read_text()


def test_actual_cisco_keychain_packet_fixture_and_checksum():
    source = pathlib.Path(__file__).parent / '2R-sha256-keychain-cisco' / 'cisco-key17-hello.bin'
    item = keywire.inspect_packet(source.read_bytes(), '10.44.53.2', '224.0.0.10',
                                  1, 1, {'key17': c2c.KEYS[17], 'direct': c2c.DIRECT})
    assert item['checksum_ok']
    assert item['auth']['key_id'] == 17
    assert item['auth']['auth_sequence'] == 0
    assert item['auth']['tlv_length'] == 56
    assert item['auth']['candidate_matches'] == []


def test_synthetic_both_keys_and_digest_input(tmp_path):
    path = tmp_path / 'wire.pcap'
    samples = [(10, '10.44.53.1', '224.0.0.10', build_packet('10.44.53.1')),
               (11, '10.44.53.2', '224.0.0.10', build_packet('10.44.53.2', 18,
                                                        c2c.KEYS[18], route=True))]
    make_pcap(path, samples)
    records = keywire.analyze(path, {'key17': c2c.KEYS[17], 'key18': c2c.KEYS[18]},
                              {'10.44.53.1', '10.44.53.2'})
    profile = keywire.window(records, {'10.44.53.1', '10.44.53.2'}, 9, 12)
    assert keywire.has_id(profile, '10.44.53.1', 17, 1)
    assert keywire.has_id(profile, '10.44.53.2', 18, 1)
    assert profile['10.44.53.2']['route_updates'] == 1
    assert len(profile['10.44.53.1']['digest_matches']) > 0
    assert len(profile['10.44.53.2']['digest_matches']) > 0


def test_tampered_hmac_not_accepted():
    packet = bytearray(build_packet('10.44.53.1'))
    packet[-1] ^= 1
    item = keywire.inspect_packet(bytes(packet), '10.44.53.1', '224.0.0.10',
                                  1, 1, {'key17': c2c.KEYS[17]})
    assert not item['checksum_ok']
    assert not item['auth']['candidate_matches']


def test_snapshot_is_bounded_and_keeps_config_neighbor_rib(tmp_path):
    path, spec, _ = scenario('KC-03')
    lab = c2c.Lab(path / 'topology.yml', tmp_path, spec)
    visited = []
    def cli(node, cmd):
        visited.append((node, cmd))
        return 'output'
    lab.cli = cli
    lab.snapshot('negative')
    assert len(visited) == 8
    assert (tmp_path / 'negative-csr1-config.log').is_file()
    assert (tmp_path / 'negative-csr2-neighbors.log').is_file()
    assert (tmp_path / 'negative-csr2-rib.log').is_file()
    lab.snapshot('recovery', detail=True)
    assert len(visited) == 22
    assert (tmp_path / 'recovery-csr1-logging.log').is_file()
    assert (tmp_path / 'recovery-csr1-topology.log').is_file()


def test_negative_probes_twice_after_dwell(tmp_path, monkeypatch):
    path, spec, _ = scenario('KC-05')
    up = {'peers': {'csr1': True, 'csr2': True},
          'routes': {'csr1': True, 'csr2': True}}
    down = {'peers': {'csr1': True, 'csr2': False},
            'routes': {'csr1': True, 'csr2': False}}
    class Fake:
        artifacts = tmp_path
        states = iter((up, down))
        def state(self):
            return next(self.states)
        def snapshot(self, *a, **kw):
            pass
        def save(self, name, text):
            (tmp_path / name).write_text(text)
    monkeypatch.setattr(c2c.time, 'sleep', lambda t: None)
    trial = c2c.Trial(Fake(), spec)
    assert trial.phase('negative', lambda: None)
    assert trial.windows['negative']['first_state'] == up
    assert trial.windows['negative']['state'] == down


def test_bootstrap_preserves_password_and_keychain_modes(tmp_path):
    path, spec, _ = scenario('KC-06')
    lab = c2c.Lab(path / 'topology.yml', tmp_path, spec)
    commands = []
    lab.config = lambda label, node, lines: commands.append((node, lines))
    lab.bootstrap(roll=True)
    assert len(commands) == 8  # 4 actions per router
    for node in c2c.NODES:
        lines = [line for host, command in commands if host == node for line in command]
        assert f'authentication mode hmac-sha-256 0 {c2c.DIRECT}' in lines
        assert f'authentication key-chain {c2c.CHAIN}' in lines
        assert 'key 17' in lines and 'key 18' in lines
        assert f'send-lifetime {c2c.EXPIRED}' in lines


def fake_trial(tmp_path, case, *, healthy=True, wrong_stays_up=False):
    path, spec, _ = scenario(case)
    states = {}
    for index, phase in enumerate(('control', 'negative', 'recovery', 'roll1', 'roll2', 'route')):
        states[phase] = {'start': index * 100 + 10,
            'settled': index * 100 + 18, 'end': index * 100 + 30,
            'state': {'peers': {n: True for n in c2c.NODES},
                      'routes': {n: True for n in c2c.NODES}}}
    for n in c2c.NODES:
        (tmp_path / f'control-{n}-config.log').write_text(
            f'authentication key-chain {c2c.CHAIN}\n')
    if case != 'KC-06':
        receiver = 'csr2' if case == 'KC-05' else 'csr1'
        states['negative']['state']['peers'][receiver] = wrong_stays_up
        states['negative']['state']['routes'][receiver] = wrong_stays_up
        states['negative']['first_state'] = {'peers': {n: True for n in c2c.NODES},
             'routes': {n: True for n in c2c.NODES}}
        states['negative']['first_state']['peers'][receiver] = wrong_stays_up
        (tmp_path / 'negative-csr2-config.log').write_text('key-string LabSHA256Wrong17\n'
            f'send-lifetime {c2c.EXPIRED}\naccept-lifetime {c2c.EXPIRED}\n')
    else:
        (tmp_path / 'roll2-csr2-config.log').write_text(f'send-lifetime {c2c.EXPIRED}\n')
    states['route']['roll_routes'] = {n: True for n in c2c.NODES}
    trial = SimpleNamespace(windows=states, lab=SimpleNamespace(artifacts=tmp_path))
    return spec, trial


def profiles_for(case, spec, *, good=True):
    def base(key):
        return {'authenticated_sha256': 4, 'bad_checksums': 0,
                'route_updates': 2, 'key_ids': {str(key): 4}}
    profiles = {}
    for phase in ('control', 'negative', 'recovery', 'roll1', 'roll2', 'route'):
        profile = {}
        for node in c2c.NODES:
            key = 18 if case == 'KC-04' and phase == 'negative' and node == 'csr2' or \
                case == 'KC-06' and (phase in ('roll2', 'route') or
                    phase == 'roll1' and node == 'csr1') else 17
            profile[spec['nodes'][node]['address']] = base(key)
        profiles[phase] = profile
    return profiles


@pytest.mark.parametrize('case', ('KC-03', 'KC-04', 'KC-05'))
def test_receive_rejection_needs_actual_neighbor_loss(case, tmp_path, monkeypatch):
    spec, trial = fake_trial(tmp_path, case, wrong_stays_up=True)
    profiles = profiles_for(case, spec)
    monkeypatch.setattr(c2c.keywire, 'window', lambda records, addresses, start, end: profiles['control'])
    monkeypatch.setattr(c2c.keywire, 'route_acks', lambda *a, **kw: {'acknowledged': 1})
    verdict, _ = c2c.assess(trial, spec, [])
    assert verdict['status'] != 'PASS'


def test_missing_control_ack_blocks_receive_claim(tmp_path, monkeypatch):
    spec, trial = fake_trial(tmp_path, 'KC-03')
    profiles = profiles_for('KC-03', spec)
    monkeypatch.setattr(c2c.keywire, 'window', lambda *a: profiles['control'])
    monkeypatch.setattr(c2c.keywire, 'route_acks', lambda *a, **kw: {'acknowledged': 0})
    result, _ = c2c.assess(trial, spec, [])
    assert result['status'] == 'BLOCKED'


def test_unobserved_rollover_route_does_not_pass(tmp_path, monkeypatch):
    spec, trial = fake_trial(tmp_path, 'KC-06')
    profile = profiles_for('KC-06', spec)
    monkeypatch.setattr(c2c.keywire, 'window', lambda *a: profile['control'])
    monkeypatch.setattr(c2c.keywire, 'route_acks', lambda *a, **kw:
        {'route_updates': 1, 'acknowledged': 1})
    trial.windows['route']['roll_routes']['csr1'] = False
    verdict, _ = c2c.assess(trial, spec, [])
    assert verdict['status'] == 'FAIL'


@pytest.mark.parametrize('case', list(c2c.CASES))
def test_complete_qualified_case_can_pass(case, tmp_path, monkeypatch):
    spec, trial = fake_trial(tmp_path, case)
    profile = profiles_for(case, spec)
    order = ('control', 'negative', 'recovery', 'roll1', 'roll2', 'route')
    def window(records, sources, start, end):
        return profile[order[(start - 10) // 100]]
    monkeypatch.setattr(c2c.keywire, 'window', window)
    monkeypatch.setattr(c2c.keywire, 'route_acks', lambda *a, **kw:
        {'route_updates': 1, 'acknowledged': 1})
    verdict, _ = c2c.assess(trial, spec, [])
    assert verdict['status'] == 'PASS', verdict


def test_key_selection_windows_exclude_prechange_packets(tmp_path, monkeypatch):
    spec, trial = fake_trial(tmp_path, 'KC-04')
    profiles = profiles_for('KC-04', spec)
    observed = {}
    for phase, data in trial.windows.items():
        data['settled'] = data['start'] + 8

    def capture_window(_records, _sources, start, end):
        phase = next(phase for phase, data in trial.windows.items()
                     if data['end'] == end)
        observed[phase] = start
        return profiles[phase]

    monkeypatch.setattr(c2c.keywire, 'window', capture_window)
    monkeypatch.setattr(c2c.keywire, 'route_acks', lambda *a, **kw:
                        {'route_updates': 1, 'acknowledged': 1})
    verdict, _ = c2c.assess(trial, spec, [])
    assert verdict['status'] == 'PASS'
    for phase in ('negative', 'recovery', 'roll1', 'roll2'):
        assert observed[phase] == trial.windows[phase]['settled']
    for phase in ('control', 'route'):
        assert observed[phase] == trial.windows[phase]['start']


def test_stale_prechange_key_id_cannot_prove_receive_rejection(tmp_path, monkeypatch):
    spec, trial = fake_trial(tmp_path, 'KC-04')
    for data in trial.windows.values():
        data['settled'] = data['start'] + 8
    profiles = profiles_for('KC-04', spec)

    def capture_window(_records, _sources, start, end):
        phase = next(phase for phase, data in trial.windows.items()
                     if data['end'] == end)
        result = profiles[phase]
        if phase == 'negative' and start == trial.windows[phase]['settled']:
            # Cisco sent key 18 only before its configuration finished.
            result = {sender: dict(data) for sender, data in result.items()}
            result[spec['nodes']['csr2']['address']]['key_ids'] = {'17': 4}
        return result

    monkeypatch.setattr(c2c.keywire, 'window', capture_window)
    monkeypatch.setattr(c2c.keywire, 'route_acks', lambda *a, **kw:
                        {'route_updates': 1, 'acknowledged': 1})
    verdict, _ = c2c.assess(trial, spec, [])
    assert verdict['status'] == 'FAIL'


def test_missing_postchange_boundary_blocks_key_selection(tmp_path):
    spec, trial = fake_trial(tmp_path, 'KC-04')
    trial.windows['negative'].pop('settled')
    verdict, profiles = c2c.assess(trial, spec, [])
    assert verdict['status'] == 'BLOCKED'
    assert 'boundary' in verdict['reason']
    assert profiles == {}
