#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Bounded, independent two-CSR SHA256 keychain receive/rollover experiments.

Each scenario starts a fresh IOS lab and authenticates key 17 before its own
negative or rollover transition.  Packet captures remain the wire authority.
"""
import argparse
import json
import re
import shutil
import sys
import time
from pathlib import Path

import yaml

import capture
import cisco_sha256_keychain_wire as keywire
from interop import (Cisco, CapturePrerequisiteError, command,
                     require_packet_access, result, write_report)

NODES = ('csr1', 'csr2')
INTF = 'GigabitEthernet2'
CHAIN = 'OE05C2C'
DIRECT = 'LabSHA256Secret'
KEYS = {17: 'LabSHA256Key17', 18: 'LabSHA256Key18'}
VALID = '00:00:00 Jan 1 2020 infinite'
EXPIRED = '00:00:00 Jan 1 2000 00:00:00 Jan 2 2000'
CASES = {'KC-03': 'secret', 'KC-04': 'key-id',
         'KC-05': 'accept', 'KC-06': 'roll'}


def require(ok, why):
    if not ok:
        raise AssertionError(why)


def validate(spec, topology, folder):
    case = spec.get('objective')
    require(case in CASES, 'unexpected keychain objective')
    require(spec.get('schema') == 'openeigrp-cisco-sha256-keychain-case/v1' and
            spec.get('name') == folder and spec.get('experiment') == CASES[case],
            'incorrect case declaration')
    require(spec.get('asn') == 4473 and spec.get('password') == DIRECT and
            spec.get('keychain') == CHAIN and
            spec.get('keys') == KEYS and spec.get('probe_seconds') in range(8, 21),
            'incorrect lab authentication specification')
    require(topology.get('name') == 'eigrp-c2c-sha' and
            topology.get('provider') == 'clab' and
            set(topology['nodes']) == set(NODES) and
            all(topology['nodes'][n].get('device') == 'csr' for n in NODES) and
            topology['defaults']['devices.csr.clab.image'] == 'vrnetlab/vr-csr:17.03.06',
            'requires the two CSR1000v reference topology')
    for node in NODES:
        suffix = '1' if node == 'csr1' else '2'
        require(spec['nodes'][node]['address'] == f'10.44.53.{suffix}' and
                spec['nodes'][node]['router_id'] == f'10.255.{suffix}.{suffix}',
                'unexpected router address')


class Lab:
    def __init__(self, topology, artifacts, spec):
        self.topology, self.artifacts, self.spec = Path(topology), Path(artifacts), spec
        self.name = yaml.safe_load(self.topology.read_text())['name']
        self.containers = {n: f'clab-{self.name}-{n}' for n in NODES}
        self.addresses, self.sessions, self.attempts = {}, {}, {}

    def save(self, name, value, append=False):
        with (self.artifacts / name).open('a' if append else 'w', encoding='utf8') as f:
            f.write(str(value))

    def mgmt(self, node):
        data = json.loads(command(['docker', 'inspect', self.containers[node]]))[0]
        for net in data['NetworkSettings']['Networks'].values():
            if net.get('IPAddress'):
                return net['IPAddress']
        raise RuntimeError(f'{node}: management address missing')

    def close_session(self, node):
        session = self.sessions.pop(node, None)
        if session is not None:
            session.__exit__(None, None, None)

    def close(self):
        for node in tuple(self.sessions):
            try:
                self.close_session(node)
            except (RuntimeError, TimeoutError, OSError):
                pass

    def operation(self, node, action, *, seconds=90):
        end = time.monotonic() + seconds
        while True:
            try:
                if node not in self.sessions:
                    session = Cisco(self.addresses[node],
                                    self.artifacts / f'{node}-cli.log')
                    session.__enter__()
                    self.sessions[node] = session
                return action(self.sessions[node])
            except (RuntimeError, TimeoutError, OSError) as exc:
                try:
                    self.close_session(node)
                except (RuntimeError, TimeoutError, OSError):
                    pass
                msg = str(exc)
                if not (msg.startswith(('Cisco SSH terminated:',
                                        'Cisco CLI prompt timed out:')) or
                        isinstance(exc, OSError)):
                    raise
                self.save(f'{node}-ssh-retries.log', msg + '\n', append=True)
                if time.monotonic() >= end:
                    raise
                time.sleep(min(3, end - time.monotonic()))

    def cli(self, node, cmd):
        return self.operation(node, lambda c: c.run(cmd))

    def config(self, label, node, lines):
        try:
            self.operation(node, lambda c: c.configure(lines))
            accepted, error = True, None
        except Exception as exc:
            accepted, error = False, str(exc)
        self.attempts[label] = {'node': node, 'commands': lines,
                                'accepted_by_cli': accepted, 'error': error}
        self.save('cisco-config-attempts.json',
                  json.dumps(self.attempts, indent=2) + '\n')
        require(accepted, f'{label}: IOS rejected configuration: {error}')

    def af(self):
        return ['router eigrp SHAKEYTEST',
                'address-family ipv4 unicast autonomous-system 4473']

    def iface(self):
        return self.af() + [f'af-interface {INTF}']

    def key(self, node, keyid, secret, *, accept=None, send=None):
        lines = [f'key chain {CHAIN}', f'key {keyid}', f'key-string {secret}']
        if accept is not None:
            lines.append(f'accept-lifetime {accept}')
        if send is not None:
            lines.append(f'send-lifetime {send}')
        self.config(f'{node}-key{keyid}-{len(self.attempts)}', node, lines)

    def lifetime(self, node, keyid, *, accept=None, send=None):
        lines = [f'key chain {CHAIN}', f'key {keyid}']
        if accept is not None:
            lines.append(f'accept-lifetime {accept}')
        if send is not None:
            lines.append(f'send-lifetime {send}')
        self.config(f'{node}-lifetime-{len(self.attempts)}', node, lines)

    def deploy(self):
        require(shutil.which('sshpass'), 'sshpass unavailable')
        image = 'vrnetlab/vr-csr:17.03.06'
        image_data = json.loads(command(['docker', 'image', 'inspect', image],
                                        timeout=25))[0]
        self.save('cisco-images.json', json.dumps({'image': image,
                 'id': image_data.get('Id')}, indent=2) + '\n')
        self.save('deploy.log', command(['netlab', 'up', '--no-config'],
                cwd=self.topology.parent, timeout=900))
        self.addresses = {node: self.mgmt(node) for node in NODES}
        for node in NODES:
            # vrnetlab returns while the CSR VM is still booting.  Give the
            # initial SSH operation the full IOS startup budget rather than
            # letting its normal 90-second reconnect limit abort deployment.
            version = self.operation(node, lambda c: c.run('show version'),
                                     seconds=450)
            require('Cisco IOS' in version, f'{node}: IOS version not available')
            self.save(f'{node}-version.log', version)
        for node in NODES:
            item = self.spec['nodes'][node]
            self.config(f'{node}-interface', node, [f'interface {INTF}',
                f'ip address {item["address"]} 255.255.255.252', 'no shutdown',
                'exit', 'interface Loopback0',
                f'ip address {item["router_id"]} 255.255.255.255', 'no shutdown'])
        return image_data.get('Id')

    @staticmethod
    def wait(reader, predicate, seconds=95):
        deadline = time.monotonic() + seconds
        last = None
        while True:
            last = reader()
            if predicate(last):
                return last
            if time.monotonic() >= deadline:
                return last
            time.sleep(min(3, deadline - time.monotonic()))

    def state(self):
        peers, routes = {}, {}
        for node in NODES:
            output = self.cli(node, 'show ip eigrp neighbors')
            peer = self.spec['nodes']['csr2' if node == 'csr1' else 'csr1']
            peers[node] = bool(re.search(r'(?<![\d.])' +
                re.escape(peer['address']) + r'(?![\d.])', output))
            rib = self.cli(node, 'show ip route ' + peer['advertised'].split('/')[0])
            routes[node] = bool(re.search(r'Known via\s+"?eigrp 4473', rib, re.I))
        return {'peers': peers, 'routes': routes}

    def route_present(self, node, prefix):
        rib = self.cli(node, 'show ip route ' + prefix.split('/')[0])
        return bool(re.search(r'Known via\s+"?eigrp 4473', rib, re.I))

    def snapshot(self, phase, *, detail=False):
        # Four CLI reads per router instead of eight on every state transition.
        commands = [('config', 'show running-config'),
                    ('keychain', 'show key chain'),
                    ('neighbors', 'show ip eigrp neighbors'),
                    ('rib', 'show ip route eigrp')]
        if detail:
            commands.extend([('topology', 'show ip eigrp topology'),
                             ('traffic', 'show ip eigrp traffic'),
                             ('logging', 'show logging')])
        for node in NODES:
            for label, cmd in commands:
                try:
                    self.save(f'{phase}-{node}-{label}.log', self.cli(node, cmd) + '\n')
                except Exception as exc:
                    self.save(f'{phase}-{node}-{label}.log', 'CLI unavailable: ' + str(exc))
                    raise

    def bootstrap(self, roll=False):
        for node in NODES:
            item = self.spec['nodes'][node]
            # Installed before EIGRP is enabled; initial INIT/UPDATE carries routes.
            address = item['advertised'].split('/')[0]
            self.config(f'{node}-loopback100', node,
                        ['interface Loopback100',
                         f'ip address {address} 255.255.255.255'])
            self.key(node, 17, KEYS[17], accept=VALID, send=VALID)
            if roll:
                self.key(node, 18, KEYS[18], accept=VALID, send=EXPIRED)
            self.config(f'{node}-eigrp', node, self.af() + [
                f'eigrp router-id {item["router_id"]}',
                'network 10.44.53.0 0.0.0.3',
                f'network {item["router_id"]} 0.0.0.0',
                f'network {address} 0.0.0.0',
                f'af-interface {INTF}',
                f'authentication mode hmac-sha-256 0 {DIRECT}',
                f'authentication key-chain {CHAIN}',
                'no passive-interface', 'no shutdown',
                'exit-af-interface', 'no shutdown'])

    def route_add(self, node):
        item = self.spec['nodes'][node]
        address = item['roll_advertised'].split('/')[0]
        self.config(f'{node}-loopback200', node, ['interface Loopback200',
                    f'ip address {address} 255.255.255.255', 'exit'] +
                    self.af() + [f'network {address} 0.0.0.0'])


class Trial:
    def __init__(self, lab, spec):
        self.lab, self.spec = lab, spec
        self.windows = {}
        self.failed = None

    def phase(self, name, action, *, target=None, detail=False, dwell=None):
        print('BEGIN', name, flush=True)
        item = {'start': time.time()}
        self.windows[name] = item
        try:
            action()
            item['settled'] = time.time()
            time.sleep(self.spec['probe_seconds'] if dwell is None else dwell)
            if target is not None:
                state = self.lab.wait(self.lab.state,
                    lambda s: all(s['peers'][n] == target['peers'][n] and
                                  s['routes'][n] == target['routes'][n]
                                  for n in target['peers']), seconds=95)
            else:
                state = self.lab.state()
            item['state'] = state
            if name == 'negative':
                # Rejecting a key must persist beyond an IOS configuration bounce.
                item['first_state'] = state
                time.sleep(8)
                item['state'] = self.lab.state()
            item['target_met'] = target is None or item['state'] == target
        except Exception as exc:
            item['error'] = str(exc)
            self.failed = str(exc)
        finally:
            if name == 'route' and 'error' not in item:
                try:
                    item['roll_routes'] = {n: self.lab.route_present(n,
                        self.spec['nodes']['csr2' if n == 'csr1' else 'csr1']['roll_advertised'])
                        for n in NODES}
                except Exception as exc:
                    item['error'] = 'post-roll route lookup: ' + str(exc)
            item['end'] = time.time()
            started = time.monotonic()
            try:
                self.lab.snapshot(name, detail=detail)
            except Exception as exc:
                item['snapshot_error'] = str(exc)
            item['snapshot_seconds'] = round(time.monotonic() - started, 3)
            self.lab.save('phase-windows.json', json.dumps(self.windows, indent=2) + '\n')
            print('END', name, 'error' if 'error' in item else 'ok', flush=True)
        return 'error' not in item

    def execute(self):
        lab, case = self.lab, self.spec['objective']
        up = {'peers': {n: True for n in NODES},
              'routes': {n: True for n in NODES}}
        if not self.phase('control', lambda: lab.bootstrap(roll=case == 'KC-06'),
                          target=up, detail=True):
            return
        if case == 'KC-03':
            self.phase('negative', lambda: lab.key('csr2', 17, 'LabSHA256Wrong17'),
                       detail=True, dwell=35)
            self.phase('recovery', lambda: lab.key('csr2', 17, KEYS[17]),
                       target=up, detail=True)
        elif case == 'KC-04':
            def mismatch():
                lab.key('csr2', 18, KEYS[18], accept=VALID, send=VALID)
                lab.lifetime('csr2', 17, send=EXPIRED)
            self.phase('negative', mismatch, detail=True, dwell=35)
            def restore():
                lab.lifetime('csr2', 17, send=VALID)
                lab.lifetime('csr2', 18, send=EXPIRED)
            self.phase('recovery', restore, target=up, detail=True)
        elif case == 'KC-05':
            self.phase('negative', lambda: lab.lifetime('csr2', 17, accept=EXPIRED),
                       detail=True, dwell=35)
            self.phase('recovery', lambda: lab.lifetime('csr2', 17, accept=VALID),
                       target=up, detail=True)
        else:
            def roll1():
                lab.lifetime('csr1', 17, send=EXPIRED)
                lab.lifetime('csr1', 18, send=VALID)
            def roll2():
                lab.lifetime('csr2', 17, send=EXPIRED)
                lab.lifetime('csr2', 18, send=VALID)
            self.phase('roll1', roll1, target=up)
            self.phase('roll2', roll2, target=up)
            def updated():
                for n in NODES:
                    lab.route_add(n)
            self.phase('route', updated, target=up, detail=True)


def assess(trial, spec, packets):
    case = spec['objective']
    windows = trial.windows
    addr = {n: spec['nodes'][n]['address'] for n in NODES}
    # INIT and route-update windows include traffic emitted while configuration
    # is being applied. Key-selection / receive-policy checks instead use only
    # traffic emitted after the IOS configuration command completed.
    post_change = {'negative', 'recovery', 'roll1', 'roll2'}
    if any('settled' not in data for phase, data in windows.items()
           if phase in post_change):
        return result('BLOCKED', reason='post-configuration capture boundary missing'), {}
    profiles = {phase: keywire.window(packets, set(addr.values()),
                                    data['settled'] if phase in post_change
                                    else data['start'], data['end'])
                for phase, data in windows.items()}

    def state(phase, node, label):
        return windows.get(phase, {}).get('state', {}).get(label, {}).get(node)

    def active(phase, node, keyid):
        return keywire.has_id(profiles.get(phase, {}), addr[node], keyid)

    def configured(phase, node, fragment):
        path = trial.lab.artifacts / f'{phase}-{node}-config.log'
        return path.is_file() and fragment in path.read_text()

    def check_all_up(phase):
        return all(state(phase, n, 'peers') and state(phase, n, 'routes')
                   for n in NODES)

    control = profiles.get('control', {})
    base = check_all_up('control') and all(active('control', n, 17) for n in NODES) and \
           all(configured('control', n, f'authentication key-chain {CHAIN}') for n in NODES) and \
           all(control.get(addr[n], {}).get('route_updates', 0) > 0 and
               control[addr[n]]['bad_checksums'] == 0 and
               keywire.route_acks(packets, addr[n],
                   addr['csr2' if n == 'csr1' else 'csr1'],
                   windows['control']['start'], windows['control']['end'],
                   expected_key=17)['acknowledged'] > 0
               for n in NODES)
    if not base:
        return result('BLOCKED', reason='matching SHA256 keychain control not verified'), profiles
    if case == 'KC-03':
        negative = active('negative', 'csr2', 17) and \
            not windows['negative'].get('first_state', {}).get('peers', {}).get('csr1', True) and \
            not state('negative', 'csr1', 'peers') and \
            not state('negative', 'csr1', 'routes') and \
            configured('negative', 'csr2', 'key-string LabSHA256Wrong17')
        recovered = check_all_up('recovery') and all(active('recovery', n, 17) for n in NODES)
    elif case == 'KC-04':
        negative = active('negative', 'csr1', 17) and \
            active('negative', 'csr2', 18) and \
            not windows['negative'].get('first_state', {}).get('peers', {}).get('csr1', True) and \
            not state('negative', 'csr1', 'peers') and \
            not state('negative', 'csr1', 'routes') and \
            configured('negative', 'csr2', f'send-lifetime {EXPIRED}')
        recovered = check_all_up('recovery') and all(active('recovery', n, 17) for n in NODES)
    elif case == 'KC-05':
        negative = active('negative', 'csr1', 17) and \
            not windows['negative'].get('first_state', {}).get('peers', {}).get('csr2', True) and \
            not state('negative', 'csr2', 'peers') and \
            not state('negative', 'csr2', 'routes') and \
            configured('negative', 'csr2', f'accept-lifetime {EXPIRED}')
        recovered = check_all_up('recovery') and all(active('recovery', n, 17) for n in NODES)
    else:
        negative = active('roll1', 'csr1', 18) and active('roll1', 'csr2', 17) and \
                   check_all_up('roll1') and check_all_up('roll2') and \
                   all(active('roll2', n, 18) for n in NODES) and \
                   configured('roll2', 'csr2', f'send-lifetime {EXPIRED}')
        post = windows.get('route', {})
        acks = {n: keywire.route_acks(packets, addr[n],
                   addr['csr2' if n == 'csr1' else 'csr1'],
                   post.get('start', float('inf')), post.get('end', float('-inf')),
                   expected_key=18) for n in NODES}
        recovered = check_all_up('route') and all(v['route_updates'] > 0 and
                       v['acknowledged'] > 0 for v in acks.values())
        route_state = windows.get('route', {}).get('roll_routes', {})
        recovered = recovered and all(route_state.values())
        return result('PASS' if negative and recovered else 'FAIL',
               finding='CONFIG_DRIVEN_ROLLOVER_RTP', before=negative,
               after=recovered, post_roll_routes=route_state,
               acknowledgments=acks), profiles
    return result('PASS' if negative and recovered else 'FAIL',
           finding='RECEIVE_KEY_REJECTION_RECOVERY', rejected=negative,
           recovered=recovered), profiles


def execute(lab, spec, report):
    paths = {n: lab.artifacts / f'{n}-sha256-keychain.pcap' for n in NODES}
    marks = {n: lab.artifacts / f'{n}-capture.json' for n in NODES}
    started = []
    trial = Trial(lab, spec)
    try:
        lab.deploy()
        for node in NODES:
            preauth = lab.cli(node, 'show running-config')
            lab.save(f'{node}-pre-auth-config.log', preauth)
            require('router eigrp ' not in preauth,
                    'EIGRP configured before capture')
        for node in NODES:
            capture.start('eth1', paths[node], marks[node],
                          container=lab.containers[node])
            started.append(node)
        trial.execute()
    except Exception as exc:
        report['error'] = str(exc)
    finally:
        for node in reversed(started):
            try:
                capture.stop(marks[node], require_packets=True)
            except Exception as exc:
                report.setdefault('capture_errors', {})[node] = str(exc)
        lab.close()
    report['windows'] = trial.windows
    report['config_attempts'] = lab.attempts
    report['diagnostic_failure'] = trial.failed
    records = []
    for node in started:
        try:
            data = keywire.analyze(paths[node],
                {'direct': DIRECT, 'key17': KEYS[17], 'key18': KEYS[18],
                 'wrong17': 'LabSHA256Wrong17'},
                {spec['nodes'][n]['address'] for n in NODES})
            lab.save(f'{node}-sha256-packets.json', json.dumps(data, indent=2) + '\n')
            if node == 'csr1':
                records = data
        except Exception as exc:
            report.setdefault('analysis_errors', {})[node] = str(exc)
    if records and all('error' not in w and 'snapshot_error' not in w
                       for w in trial.windows.values()):
        outcome, profiles = assess(trial, spec, records)
        report['wire'] = profiles
    else:
        outcome = result('BLOCKED', reason=trial.failed or report.get('error') or
                         report.get('analysis_errors') or 'no captured packets')
    report['objectives'] = {spec['objective']: outcome}
    report['status'] = ('PASS' if outcome['status'] == 'PASS' else 'FAIL')
    return report['status'] == 'PASS'


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--scenario', type=Path, required=True)
    parser.add_argument('--topology', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    args = parser.parse_args(argv)
    args.artifacts.mkdir(parents=True, exist_ok=True)
    spec = yaml.safe_load(args.scenario.read_text())
    report = {'scenario': spec.get('name'), 'status': 'NOT_RUN', 'objectives': {}}
    try:
        validate(spec, yaml.safe_load(args.topology.read_text()),
                 args.scenario.parent.name)
        require_packet_access()
        lab = Lab(args.topology, args.artifacts, spec)
        passed = execute(lab, spec, report)
    except Exception as exc:
        report['error'] = str(exc)
        report['objectives'] = {spec['objective']: result('BLOCKED', reason=str(exc))}
        passed = False
    report['status'] = 'PASS' if passed else 'FAIL'
    report['required'] = [spec['objective']]
    write_report(args.artifacts, report)
    for case, outcome in report['objectives'].items():
        print(outcome['status'], case, outcome.get('finding', outcome.get('reason', '')),
              flush=True)
    return 0 if passed else 1
