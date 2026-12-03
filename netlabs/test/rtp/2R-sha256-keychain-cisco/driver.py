#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
# Copyright (C) 2026 Donnie V. Savage
"""Cisco-only SHA256 keychain qualification using two CSR1000v routers.

Wire observations and IOS receive behavior are separate evidence. The runner
owns topology teardown. No OpenEIGRP implementation participates.
"""
import argparse
import datetime as dt
import ipaddress
import json
from pathlib import Path
import re
import shutil
import sys
import time

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'common'))
import capture
from interop import (Cisco, CapturePrerequisiteError, command,
                     require_packet_access, result, write_report)
import keychain_wire

NODES = ('csr1', 'csr2')
CASES = ('KC-01', 'KC-02', 'KC-03', 'KC-04', 'KC-05', 'KC-06')
ROUTER = 'SHAKEYTEST'
INTF = 'GigabitEthernet2'


def require(ok, reason):
    if not ok:
        raise AssertionError(reason)


def validate(spec, topology):
    require(spec.get('schema') == 'openeigrp-cisco-sha256-keychain-c2c/v1' and
            spec.get('name') == '2R-sha256-keychain-cisco' and
            tuple(spec.get('objectives', ())) == CASES, 'unexpected scenario schema')
    require(spec.get('asn') == 4473 and spec.get('family') == 'ipv4' and
            spec.get('instance') == ROUTER and
            tuple(spec.get('nodes', ())) == NODES, 'incorrect address family or routers')
    require(spec.get('password') == 'LabSHA256Secret' and
            spec.get('keychain') == 'OE05C2C' and
            spec.get('keys') == {17: 'LabSHA256Key17', 18: 'LabSHA256Key18',
                                 19: 'LabSHA256Key19'}, 'unexpected lab secrets')
    require(8 <= spec.get('probe_seconds', 0) <= 40, 'invalid capture dwell')
    require(topology.get('name') == 'eigrp-c2c-sha' and
            topology.get('provider') == 'clab' and
            re.fullmatch(r'eigrp-[a-z0-9-]{1,10}', topology['name']),
            'invalid netlab topology')
    require(set(topology.get('nodes', {})) == set(NODES) and
            all(topology['nodes'][n].get('device') == 'csr' for n in NODES),
            'test requires precisely two Cisco CSR1000v routers')
    for node in NODES:
        data = spec['nodes'][node]
        require(ipaddress.ip_address(data['address']).version == 4 and
                ipaddress.ip_address(data['router_id']).version == 4 and
                ipaddress.ip_network(data['advertised']).prefixlen == 32 and
                ipaddress.ip_network(data['roll_advertised']).prefixlen == 32 and
                ipaddress.ip_network(data['matching_advertised']).prefixlen == 32 and
                len({data['advertised'], data['roll_advertised'],
                     data['matching_advertised']}) == 3,
                'invalid Cisco IPv4 fixture')
    require(topology['defaults']['devices.csr.clab.image'] == 'vrnetlab/vr-csr:17.03.06',
            'wrong Cisco reference image')


class Lab:
    def __init__(self, topology, artifacts, spec):
        self.topology = Path(topology)
        self.artifacts = Path(artifacts)
        self.spec = spec
        self.name = yaml.safe_load(self.topology.read_text())['name']
        self.containers = {n: f'clab-{self.name}-{n}' for n in NODES}
        self.addresses = {}
        self.attempts = {}
        self.sessions = {}

    def save(self, name, data, append=False):
        with (self.artifacts / name).open('a' if append else 'w', encoding='utf8') as stream:
            stream.write(str(data))

    def mgmt(self, node):
        info = json.loads(command(['docker', 'inspect', self.containers[node]]))[0]
        for net in info['NetworkSettings']['Networks'].values():
            if net.get('IPAddress'):
                return net['IPAddress']
        raise RuntimeError(f'{node}: no management IPv4 address')

    def retry_ssh(self, node, action, seconds=150):
        deadline = time.monotonic() + seconds
        while True:
            try:
                return action()
            except (RuntimeError, TimeoutError, OSError) as exc:
                message = str(exc)
                if not (message.startswith('Cisco SSH terminated:') or
                        message.startswith('Cisco CLI prompt timed out:') or
                        isinstance(exc, OSError)):
                    raise
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise
                self.save(f'{node}-ssh-retries.log', message + '\n', append=True)
                time.sleep(min(5, remaining))

    def session(self, node):
        """Reuse IOS CLI sessions; reopening SSH for every poll is prohibitive."""
        if node not in self.sessions:
            router = Cisco(self.addresses[node], self.artifacts / f'{node}-cli.log')
            router.__enter__()
            self.sessions[node] = router
        return self.sessions[node]

    def session_close(self, node):
        router = self.sessions.pop(node, None)
        if router is not None:
            try:
                router.__exit__(None, None, None)
            except (OSError, RuntimeError, TimeoutError):
                pass

    def close(self):
        for node in tuple(self.sessions):
            self.session_close(node)

    def operation(self, node, action):
        def run():
            try:
                return action(self.session(node))
            except (RuntimeError, TimeoutError, OSError):
                # Never reuse a potentially desynchronized SSH/IOS session.
                self.session_close(node)
                raise
        return self.retry_ssh(node, run)

    def cli(self, node, cmd):
        return self.operation(node, lambda router: router.run(cmd))

    def config(self, node, lines):
        return self.operation(node, lambda router: router.configure(lines))

    def attempt(self, label, node, lines):
        try:
            self.config(node, lines)
            accepted, error = True, None
        except Exception as exc:
            accepted, error = False, str(exc)
        self.attempts[label] = dict(node=node, commands=lines,
                                    accepted_by_cli=accepted, error=error)
        self.save('cisco-config-attempts.json', json.dumps(self.attempts, indent=2) + '\n')
        return accepted

    @staticmethod
    def wait(reader, predicate, seconds=120, interval=3):
        deadline = time.monotonic() + seconds
        last = None
        while True:
            try:
                last = reader()
                if predicate(last):
                    return last
            except (RuntimeError, OSError, TimeoutError) as exc:
                last = str(exc)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError('Cisco condition not reached: ' + str(last)[-1600:])
            time.sleep(min(interval, remaining))

    def deploy(self):
        require(shutil.which('sshpass'), 'sshpass unavailable on netlab host')
        image = 'vrnetlab/vr-csr:17.03.06'
        info = json.loads(command(['docker', 'image', 'inspect', image], timeout=25))[0]
        self.save('cisco-images.json', json.dumps({'image': image, 'id': info.get('Id')},
                                                 indent=2) + '\n')
        # Native two-CSR control uses serial IOS configuration, not parallel Ansible.
        self.save('deploy.log', command(['netlab', 'up', '--no-config'],
                                        cwd=self.topology.parent, timeout=900))
        self.addresses = {node: self.mgmt(node) for node in NODES}
        for node in NODES:
            version = self.wait(lambda node=node: self.cli(node, 'show version'),
                                lambda text: 'Cisco IOS' in text, 450)
            self.save(f'{node}-version.log', version)
        for node in NODES:
            item = self.spec['nodes'][node]
            self.config(node, [f'interface {INTF}',
                f'ip address {item["address"]} 255.255.255.252', 'no shutdown',
                'exit', 'interface Loopback0',
                f'ip address {item["router_id"]} 255.255.255.255', 'no shutdown'])
            self.wait(lambda node=node: self.cli(node, 'show ip interface brief'),
                lambda out, address=item['address']: any(re.search(
                    r'^GigabitEthernet2\s+' + re.escape(address) + r'\s+.*\bup\s+up\s*$',
                    line.strip()) for line in out.splitlines()), 150)
        return info.get('Id')

    def af(self):
        return [f'router eigrp {ROUTER}',
                'address-family ipv4 unicast autonomous-system 4473']

    def iface(self):
        return self.af() + [f'af-interface {INTF}']

    def key(self, node, keyid, secret, *, accept=None, send=None, label=None):
        lines = [f'key chain {self.spec["keychain"]}', f'key {keyid}',
                 f'key-string {secret}']
        if accept is not None:
            lines.append(f'accept-lifetime {accept}')
        if send is not None:
            lines.append(f'send-lifetime {send}')
        self.ensure(label or f'{node}-key-{keyid}', node, lines)

    def ensure(self, label, node, lines):
        require(self.attempt(label, node, lines), f'{label}: Cisco rejected configuration')

    def direct(self, node):
        item = self.spec['nodes'][node]
        self.ensure(f'{node}-direct', node, self.af() + [
            f'eigrp router-id {item["router_id"]}',
            'network 10.44.53.0 0.0.0.3',
            f'network {item["router_id"]} 0.0.0.0',
            f'af-interface {INTF}',
            f'authentication mode hmac-sha-256 0 {self.spec["password"]}',
            'no passive-interface', 'no shutdown',
            'exit-af-interface', 'no shutdown'])
        self.require_config(node, direct=True, chain=False)

    def attach(self, node):
        self.key(node, 17, self.spec['keys'][17])
        self.ensure(f'{node}-attach', node, self.iface() + [
            f'authentication key-chain {self.spec["keychain"]}'])
        self.require_config(node, direct=True, chain=True)

    def require_config(self, node, *, direct=True, chain=True):
        config = self.cli(node, 'show running-config')
        self.save(f'{node}-configuration.log', config)
        require(('authentication mode hmac-sha-256 ' in config) == direct and
                (f'authentication key-chain {self.spec["keychain"]}' in config) == chain,
                f'{node}: required authentication commands not retained')
        return config

    def neighbors(self):
        return {node: self.cli(node, 'show ip eigrp neighbors') for node in NODES}

    def peer_state(self):
        outputs = self.neighbors()
        return {node: bool(re.search(r'(?<![0-9.])' +
                          re.escape(self.spec['nodes'][node]['neighbor']) +
                          r'(?![0-9.])', outputs[node])) for node in NODES}

    def expect_peers(self, present, seconds=95):
        return self.wait(self.peer_state,
                         lambda states: all(value == present for value in states.values()),
                         seconds)

    def route_present(self, node, prefix):
        text = self.cli(node, 'show ip route ' + prefix.split('/')[0])
        return bool(re.search(r'Known via\s+"?eigrp 4473', text, re.I))

    def route_state(self):
        return {node: self.route_present(node,
                self.spec['nodes']['csr2' if node == 'csr1' else 'csr1']['advertised'])
                for node in NODES}

    def expect_routes(self, present, seconds=95):
        return self.wait(self.route_state,
                         lambda states: all(value == present for value in states.values()),
                         seconds)

    def add_route(self, node, number):
        key = {100: 'advertised', 150: 'matching_advertised',
               200: 'roll_advertised'}[number]
        prefix = self.spec['nodes'][node][key]
        address = prefix.split('/')[0]
        # A distinct Loopback avoids depending on route re-advertisement alone.
        self.ensure(f'{node}-route-{number}', node,
                    [f'interface Loopback{number}',
                     f'ip address {address} 255.255.255.255',
                     'exit'] + self.af() + [f'network {address} 0.0.0.0'])

    def snapshot(self, name):
        for node in NODES:
            queries = (
                ('config', 'show running-config'),
                ('clock', 'show clock'), ('keychain', 'show key chain'),
                ('neighbors', 'show ip eigrp neighbors'),
                ('topology', 'show ip eigrp topology'),
                ('rib', 'show ip route eigrp'), ('logging', 'show logging'),
                ('traffic', 'show ip eigrp traffic'))
            for tag, cmd in queries:
                try:
                    value = self.cli(node, cmd)
                except Exception as exc:
                    value = 'CLI unavailable: ' + str(exc)
                    if isinstance(exc, (OSError, TimeoutError)) or str(exc).startswith(
                            ('Cisco SSH terminated:', 'Cisco CLI prompt timed out:')):
                        self.save(f'{name}-{node}-snapshot-error.log', value + '\n')
                        self.save(f'{name}-{node}-{tag}.log', value + '\n')
                        break
                self.save(f'{name}-{node}-{tag}.log', value + '\n')

    def collect_logs(self):
        for node, container in self.containers.items():
            self.save(f'{node}-container.log', command(['docker', 'logs', container],
                                                       timeout=25, check=False))
        self.save('docker-stats.log', command(['docker', 'stats', '--no-stream',
            '--format', '{{.Name}} {{.MemUsage}} {{.CPUPerc}}',
            *self.containers.values()], timeout=35, check=False))


class Experiment:
    def __init__(self, lab, report, spec):
        self.lab, self.report, self.spec = lab, report, spec
        self.windows = {}
        self.failure = None

    def phase(self, name, action, expected=None, *, dwell=None):
        """Mark windows around state changes; never combine different key states."""
        item = {'start': time.time()}
        self.windows[name] = item
        try:
            action()
            item['settled'] = time.time()
            time.sleep(self.spec['probe_seconds'] if dwell is None else dwell)
            if expected is not None:
                peers, routes = expected
                self.lab.expect_peers(peers)
                self.lab.expect_routes(routes)
            item['observed_peers'] = self.lab.peer_state()
            item['observed_routes'] = self.lab.route_state()
        except Exception as exc:
            item['error'] = str(exc)
            self.failure = str(exc)
        finally:
            item['end'] = time.time()
            snapshot_start = time.monotonic()
            try:
                self.lab.snapshot(name)
            except Exception as exc:
                item['snapshot_error'] = str(exc)
            item['snapshot_seconds'] = round(time.monotonic() - snapshot_start, 3)
            self.lab.save('phase-windows.json', json.dumps(self.windows, indent=2) + '\n')
        return 'error' not in item

    def execute(self):
        lab, spec = self.lab, self.spec
        if not self.phase('direct', lambda: [lab.direct(node) for node in NODES],
                          (True, False)):
            return
        # Trigger distinct route UPDATEs after adjacencies are authenticated.
        if not self.phase('direct-routes', lambda: [lab.add_route(node, 100)
                                      for node in NODES], (True, True)):
            return
        if not self.phase('matching', lambda: [lab.attach(node) for node in NODES],
                          (True, True)):
            return
        def update_matching():
            for node in NODES:
                lab.add_route(node, 150)
            lab.wait(lambda: {node: lab.route_present(node, spec['nodes'][
                'csr2' if node == 'csr1' else 'csr1']['matching_advertised'])
                for node in NODES}, lambda states: all(states.values()), 120)
        if not self.phase('matching-route', update_matching, (True, True)):
            return
        # Test whether a different direct password affects a keychain-active
        # session. Record actual neighbor behavior; do not presume precedence.
        if not self.phase('direct-mismatch', lambda: lab.ensure('direct-mismatch-csr2',
            'csr2', lab.iface() + [
                'authentication mode hmac-sha-256 0 LabSHA256WrongDirect']),
            dwell=25):
            return
        if not self.phase('direct-restore', lambda: lab.ensure('direct-restore-csr2',
            'csr2', lab.iface() + [
                f'authentication mode hmac-sha-256 0 {spec["password"]}']),
            (True, True)):
            return
        if not self.phase('wrong-secret', lambda: lab.key('csr2', 17,
                          'LabSHA256Wrong17', label='wrong-secret17'), (False, False)):
            return
        if not self.phase('secret-recovery', lambda: lab.key('csr2', 17,
                          spec['keys'][17], label='restore-secret17'), (True, True)):
            return
        if not self.phase('id-mismatch', lambda: (
            lab.key('csr2', 18, spec['keys'][18], label='add-key18-csr2'),
            lab.ensure('expire-send17-csr2', 'csr2',
                [f'key chain {spec["keychain"]}', 'key 17',
                 'send-lifetime 00:00:00 Jan 1 2000 00:00:00 Jan 2 2000'])),
                None, dwell=25):
            return
        if not self.phase('id-recovery', lambda: (
            lab.ensure('remove-key18-csr2', 'csr2',
                [f'key chain {spec["keychain"]}', 'no key 18']),
            lab.ensure('restore-key17-csr2', 'csr2',
                [f'key chain {spec["keychain"]}', 'key 17',
                 'send-lifetime 00:00:00 Jan 1 2020 infinite',
                 'accept-lifetime 00:00:00 Jan 1 2020 infinite'])),
                (True, True)):
            return
        if not self.phase('expired-accept', lambda: lab.ensure('expire-accept17-csr2',
            'csr2', [f'key chain {spec["keychain"]}', 'key 17',
                     'accept-lifetime 00:00:00 Jan 1 2000 00:00:00 Jan 2 2000']),
                None, dwell=25):
            return
        if not self.phase('accept-recovery', lambda: lab.ensure('restore-accept17-csr2',
            'csr2', [f'key chain {spec["keychain"]}', 'key 17',
                     'accept-lifetime 00:00:00 Jan 1 2020 infinite']),
                (True, True)):
            return
        # Both keys accepted during rollover. Send lifetime alone selects output.
        def both_keys():
            for node in NODES:
                lab.ensure(f'{node}-lifetime17', node,
                    [f'key chain {spec["keychain"]}', 'key 17',
                     'send-lifetime 00:00:00 Jan 1 2020 infinite',
                     'accept-lifetime 00:00:00 Jan 1 2020 infinite'])
                lab.key(node, 18, spec['keys'][18],
                    accept='00:00:00 Jan 1 2020 infinite',
                    send='00:00:00 Jan 1 2020 infinite')
        if not self.phase('overlap', both_keys, (True, True)):
            return
        if not self.phase('roll-csr1', lambda: lab.ensure('expire-send17-csr1',
            'csr1', [f'key chain {spec["keychain"]}', 'key 17',
                     'send-lifetime 00:00:00 Jan 1 2000 00:00:00 Jan 2 2000']),
            (True, True)):
            return
        if not self.phase('roll-csr2', lambda: lab.ensure('expire-send17-csr2-roll',
            'csr2', [f'key chain {spec["keychain"]}', 'key 17',
                     'send-lifetime 00:00:00 Jan 1 2000 00:00:00 Jan 2 2000']),
            (True, True)):
            return
        # New route UPDATE proves post-rollover RTP, not just stale adjacency.
        def update_after_roll():
            for node in NODES:
                lab.add_route(node, 200)
            lab.wait(lambda: {node: lab.route_present(node, spec['nodes'][
                'csr2' if node == 'csr1' else 'csr1']['roll_advertised'])
                for node in NODES}, lambda states: all(states.values()), 120)
        self.phase('roll-route', update_after_roll, (True, True))


def assess(report, records, windows, spec, *, configs, failures):
    """Evaluate protocol behavior separately from digest-hypothesis matches."""
    addresses = {spec['nodes'][node]['address'] for node in NODES}
    profiles = {name: keychain_wire.window(records, addresses, t['start'], t['end'])
                for name, t in windows.items()}
    report['windows'] = windows
    report['wire'] = profiles
    objectives = report['objectives']

    def observed(phase, ids=None):
        if phase not in windows or 'error' in windows[phase]:
            return False
        for src in addresses:
            stats = profiles[phase][src]
            if stats['authenticated_sha256'] < 2 or stats['bad_checksums']:
                return False
            if ids is not None and not any(str(value) in stats['key_ids'] for value in ids):
                return False
        return True

    def stable(*phases, present=True):
        return all(phase in windows and 'error' not in windows[phase] and
                   all(value == present for value in windows[phase]['observed_peers'].values()) and
                   all(value == present for value in windows[phase]['observed_routes'].values())
                   for phase in phases)

    def claim(case, ok, message, **details):
        objectives[case] = result('PASS' if ok else 'FAIL', finding=message, **details)

    candidates = {'direct': spec['password'], 'wrong-direct': 'LabSHA256WrongDirect',
                  'key17': spec['keys'][17], 'key18': spec['keys'][18],
                  'key19': spec['keys'][19], 'wrong17': 'LabSHA256Wrong17'}
    # Baseline: independently verify the established direct-password profile.
    def direct_matches():
        return all(any(m['secret'] == 'direct' and
                       m['key'] == 'newline-secret-source' and
                       m['input'] == 'zero-checksum/full'
                       for m in profiles['direct'][src]['digest_matches'])
                   for src in addresses)

    kc01 = observed('direct', {0}) and observed('direct-routes', {0}) and \
        stable('direct-routes') and direct_matches()
    for node in NODES:
        src = spec['nodes'][node]['address']
        peer = spec['nodes']['csr2' if node == 'csr1' else 'csr1']['address']
        window = windows.get('direct-routes', {})
        acks = keychain_wire.route_acks(records, src, peer,
            window.get('start', float('inf')),
            window.get('end', float('-inf')), expected_key=0)
        report.setdefault('direct_route_acks', {})[node] = acks
        kc01 = kc01 and acks['route_updates'] > 0 and acks['acknowledged'] > 0
    claim('KC-01', kc01, 'DIRECT_SHA256_CONTROL',
          note='Direct HMAC match and adjacency/route control required')
    if not kc01:
        for case in CASES[1:]:
            objectives[case] = result('BLOCKED', reason='Cisco direct-password control not proven')
        return

    def phase_config(phase, node, text):
        return text in configs.get((phase, node), '')

    def key_config(phase, node, keyid, text):
        config = configs.get((phase, node), '')
        chain = re.search(r'(?ms)^key chain ' + re.escape(spec['keychain']) +
                          r'\s*\n(.*?)(?=^!|^key chain |\Z)', config)
        if chain is None:
            return False
        key = re.search(r'(?ms)^ key ' + str(keyid) +
                        r'\s*\n(.*?)(?=^ key \d+|\Z)', chain.group(1))
        return key is not None and text in key.group(1)

    matching = observed('matching', {17}) and observed('matching-route', {17}) and \
        stable('matching', 'matching-route') and all(
        phase_config('matching', node, f'authentication key-chain {spec["keychain"]}')
        for node in NODES)
    for node in NODES:
        src = spec['nodes'][node]['address']
        peer = spec['nodes']['csr2' if node == 'csr1' else 'csr1']['address']
        window = windows.get('matching-route', {})
        acks = keychain_wire.route_acks(records, src, peer,
            window.get('start', float('inf')),
            window.get('end', float('-inf')), expected_key=17)
        report.setdefault('keychain_route_acks', {})[node] = acks
        matching = matching and acks['route_updates'] > 0 and acks['acknowledged'] > 0
    claim('KC-02', matching, 'TWO_CISCO_KEYCHAIN_ADJACENCY',
          note='Requires matching key ID 17, Cisco adjacency and installed routes')
    if 'direct-mismatch' in windows and 'direct-restore' in windows:
        mismatch_state = windows['direct-mismatch']
        report['direct_password_precedence'] = {
            'status': 'OBSERVED' if 'error' not in mismatch_state and
                stable('direct-restore') and observed('direct-mismatch', {17})
                else 'INCONCLUSIVE',
            'mismatched_direct_password_neighbor_state':
                mismatch_state.get('observed_peers'),
            'mismatched_direct_password_routes':
                mismatch_state.get('observed_routes'),
            'restored': stable('direct-restore'),
            'note': 'Observed session state is not independent key-derivation proof',
        }
    if not matching:
        for case in CASES[2:]:
            objectives[case] = result('BLOCKED', reason='matching Cisco keychain adjacency not proven')
        return

    for case, required in (('KC-03', ('wrong-secret', 'secret-recovery')),
                            ('KC-04', ('id-mismatch', 'id-recovery')),
                            ('KC-05', ('expired-accept', 'accept-recovery')),
                            ('KC-06', ('overlap', 'roll-csr1', 'roll-csr2', 'roll-route'))):
        if not all(phase in windows for phase in required):
            objectives[case] = result('BLOCKED', reason='phase not reached: ' +
                ', '.join(phase for phase in required if phase not in windows))

    negative = observed('wrong-secret') and stable('wrong-secret', present=False) and \
        key_config('wrong-secret', 'csr2', 17, 'key-string LabSHA256Wrong17')
    recovered = observed('secret-recovery', {17}) and stable('secret-recovery')
    if 'KC-03' not in objectives:
        claim('KC-03', negative and recovered, 'SECRET_REJECTION_AND_RECOVERY',
              negative=negative, recovered=recovered)
    mismatch_state = windows.get('id-mismatch', {})
    mismatch = observed('id-mismatch') and \
        not mismatch_state.get('observed_peers', {}).get('csr1', True) and \
        not mismatch_state.get('observed_routes', {}).get('csr1', True) and \
        keychain_wire.has_id(profiles['id-mismatch'], spec['nodes']['csr1']['address'], 17) and \
        keychain_wire.has_id(profiles['id-mismatch'], spec['nodes']['csr2']['address'], 18) and \
        key_config('id-mismatch', 'csr2', 17,
                   'send-lifetime 00:00:00 Jan 1 2000 00:00:00 Jan 2 2000')
    id_recovered = observed('id-recovery', {17}) and stable('id-recovery')
    if 'KC-04' not in objectives:
        claim('KC-04', mismatch and id_recovered, 'KEY_ID_REJECTION_AND_RECOVERY',
              negative=mismatch, recovered=id_recovered)
    expired_state = windows.get('expired-accept', {})
    expired = observed('expired-accept', {17}) and \
        key_config('expired-accept', 'csr2', 17,
                   'accept-lifetime 00:00:00 Jan 1 2000 00:00:00 Jan 2 2000') and \
        not expired_state.get('observed_peers', {}).get('csr2', True) and \
        not expired_state.get('observed_routes', {}).get('csr2', True) and \
        all(phase_config('expired-accept', node,
                f'authentication key-chain {spec["keychain"]}') for node in NODES)
    accept_recovered = observed('accept-recovery', {17}) and stable('accept-recovery')
    if 'KC-05' not in objectives:
        claim('KC-05', expired and accept_recovered, 'ACCEPT_LIFETIME_AND_RECOVERY',
              expired_rejects=expired, recovered=accept_recovered)
    rolled = observed('overlap', {17}) and observed('roll-csr1') and \
        key_config('roll-csr1', 'csr1', 17,
                   'send-lifetime 00:00:00 Jan 1 2000 00:00:00 Jan 2 2000') and \
        key_config('roll-csr2', 'csr2', 17,
                   'send-lifetime 00:00:00 Jan 1 2000 00:00:00 Jan 2 2000') and \
        key_config('overlap', 'csr1', 18, 'accept-lifetime') and \
        key_config('overlap', 'csr2', 18, 'accept-lifetime') and \
        observed('roll-csr2') and observed('roll-route', {18}) and \
        keychain_wire.has_id(profiles['roll-csr1'], spec['nodes']['csr1']['address'], 18) and \
        keychain_wire.has_id(profiles['roll-csr2'], spec['nodes']['csr2']['address'], 18) and \
        stable('overlap', 'roll-csr1', 'roll-csr2', 'roll-route')
    for node in NODES:
        src = spec['nodes'][node]['address']
        other = spec['nodes']['csr2' if node == 'csr1' else 'csr1']['address']
        acks = keychain_wire.route_acks(records, src, other,
                    windows.get('roll-route', {}).get('start', float('inf')),
                    windows.get('roll-route', {}).get('end', float('-inf')),
                    expected_key=18)
        report.setdefault('post_roll_route_acks', {})[node] = acks
        rolled = rolled and acks['route_updates'] > 0 and acks['acknowledged'] > 0
    if 'KC-06' not in objectives:
        claim('KC-06', rolled, 'CONFIG_DRIVEN_KEY_ROLLOVER_AND_RTP',
              note='This is configuration-driven rollover, not scheduled time-triggered rollover')
    report['digest_candidates'] = candidates
    report['note'] = ('Digest hypothesis nonmatches do not disprove Cisco SHA256. '
                      'Rollover uses explicit lifetime changes, not clock-based expiration.')


def execute(lab, report, spec):
    experiments = Experiment(lab, report, spec)
    pcaps = {n: lab.artifacts / f'{n}-sha256-keychain.pcap' for n in NODES}
    markers = {n: lab.artifacts / f'{n}-sha256-keychain.capture.json' for n in NODES}
    started = []
    records = []
    try:
        lab.deploy()
        for node in NODES:
            preauth = lab.cli(node, 'show running-config')
            lab.save(f'{node}-pre-auth-config.log', preauth)
            require('router eigrp ' not in preauth and
                    'authentication mode hmac-sha-256 ' not in preauth,
                    f'{node}: EIGRP already configured before capture')
        for node in NODES:
            capture.start('eth1', pcaps[node], markers[node],
                          container=lab.containers[node])
            started.append(node)
        experiments.execute()
    except Exception as exc:
        report['error'] = str(exc)
    finally:
        for node in reversed(started):
            try:
                capture.stop(markers[node], require_packets=True)
            except Exception as exc:
                report.setdefault('capture_errors', {})[node] = str(exc)
        for node in NODES:
            if node not in started:
                continue
            try:
                candidates = {'direct': spec['password'],
                    'wrong-direct': 'LabSHA256WrongDirect',
                    'key17': spec['keys'][17], 'key18': spec['keys'][18],
                    'key19': spec['keys'][19], 'wrong17': 'LabSHA256Wrong17'}
                data = keychain_wire.analyze(pcaps[node], candidates,
                      {spec['nodes'][n]['address'] for n in NODES})
                lab.save(f'{node}-sha256-packets.json', json.dumps(data, indent=2) + '\n')
                if node == 'csr1':
                    records = data
            except Exception as exc:
                report.setdefault('analysis_errors', {})[node] = str(exc)
        try:
            lab.collect_logs()
        except Exception as exc:
            report['collection_error'] = str(exc)
        finally:
            lab.close()

    configs = {}
    for phase in experiments.windows:
        for node in NODES:
            path = lab.artifacts / f'{phase}-{node}-config.log'
            if path.is_file():
                configs[(phase, node)] = path.read_text()
    if records:
        try:
            assess(report, records, experiments.windows, spec,
                   configs=configs, failures=experiments.failure)
        except Exception as exc:
            report['analysis_error'] = str(exc)
    else:
        report['analysis_error'] = 'No packet analysis from Cisco capture'
    report['diagnostic_failure'] = experiments.failure
    report['config_attempts'] = lab.attempts
    for case in CASES:
        report['objectives'].setdefault(case, result('BLOCKED',
               reason=report.get('analysis_error') or report.get('error') or
               experiments.failure or 'phase not reached'))
    report['status'] = ('PASS' if all(report['objectives'][c]['status'] == 'PASS'
                                      for c in CASES) else 'FAIL')
    return report['status'] == 'PASS'


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--scenario', type=Path, required=True)
    parser.add_argument('--topology', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    args = parser.parse_args(argv)
    args.artifacts.mkdir(parents=True, exist_ok=True)
    report = {'scenario': '2R-sha256-keychain-cisco', 'objectives': {},
              'status': 'NOT_RUN'}
    try:
        spec = yaml.safe_load(args.scenario.read_text())
        validate(spec, yaml.safe_load(args.topology.read_text()))
        require_packet_access()
        lab = Lab(args.topology, args.artifacts, spec)
        passed = execute(lab, report, spec)
    except CapturePrerequisiteError as exc:
        report['error'] = str(exc)
        report['objectives'] = {case: result('BLOCKED', reason=str(exc)) for case in CASES}
        passed = False
    except Exception as exc:
        report['error'] = str(exc)
        report['objectives'] = {case: result('BLOCKED', reason=str(exc)) for case in CASES}
        passed = False
    report['status'] = 'PASS' if passed else 'FAIL'
    report['required'] = CASES
    write_report(args.artifacts, report)
    for case in CASES:
        outcome = report['objectives'][case]
        print(outcome['status'], case, outcome.get('finding', outcome.get('reason', '')),
              flush=True)
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
