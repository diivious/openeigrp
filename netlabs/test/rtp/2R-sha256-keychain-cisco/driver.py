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
import cisco_sha256_keychain_derive as derive

NODES = ('csr1', 'csr2')
CASES = ('KC-01', 'KC-02')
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

    def route_state(self, field='advertised'):
        return {node: self.route_present(node,
                self.spec['nodes']['csr2' if node == 'csr1' else 'csr1'][field])
                for node in NODES}

    def state(self, field):
        # Observe both checks once per poll, not twice after convergence.
        return {'peers': self.peer_state(), 'routes': self.route_state(field)}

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
        # Preserve proof without 16 slow IOS show calls after every phase.
        queries = (('config', 'show running-config'),
                   ('keychain', 'show key chain'),
                   ('neighbors', 'show ip eigrp neighbors'),
                   ('rib', 'show ip route eigrp'),
                   ('traffic', 'show ip eigrp traffic'))
        for node in NODES:
            for tag, cmd in queries:
                try:
                    self.save(f'{name}-{node}-{tag}.log', self.cli(node, cmd) + '\n')
                except Exception as exc:
                    self.save(f'{name}-{node}-snapshot-error.log', str(exc) + '\n')
                    break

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

    def phase(self, name, action, *, route_field):
        item = {'start': time.time()}
        self.windows[name] = item
        try:
            action()
            item['settled'] = time.time()
            time.sleep(self.spec['probe_seconds'])
            state = self.lab.wait(lambda: self.lab.state(route_field),
                lambda state: all(state['peers'].values()) and
                              all(state['routes'].values()), seconds=80)
            item['observed_peers'] = state['peers']
            item['observed_routes'] = state['routes']
        except Exception as exc:
            item['error'] = str(exc)
            self.failure = str(exc)
        finally:
            item['end'] = time.time()
            started = time.monotonic()
            try:
                self.lab.snapshot(name)
            except Exception as exc:
                item['snapshot_error'] = str(exc)
            item['snapshot_seconds'] = round(time.monotonic() - started, 3)
            self.lab.save('phase-windows.json', json.dumps(self.windows, indent=2) + '\n')
        return 'error' not in item

    def execute(self):
        lab = self.lab
        if not self.phase('direct', lambda: [lab.direct(node) for node in NODES],
                          route_field='router_id'):
            return
        # New routes must be learned and ACKed under key ID 17, not just under
        # the direct-password profile used during neighbor initialization.
        def keychain_routes():
            for node in NODES:
                lab.attach(node)
            for node in NODES:
                lab.add_route(node, 100)
        self.phase('matching', keychain_routes, route_field='advertised')


def digest_evidence(path, windows, spec):
    """Verify every captured SHA256 packet in the test windows independently."""
    sources = {spec['nodes'][node]['address'] for node in NODES}
    checks = {phase: {src: {'valid': 0, 'bad': 0, 'keys': {}}
                      for src in sources} for phase in windows}
    for item in derive.pcap_packets(path):
        src = item['source']
        if src not in sources:
            continue
        for phase, window in windows.items():
            if not window['start'] <= item['timestamp'] <= window['end']:
                continue
            value = derive.verify(item['packet'], src, spec['password'],
                {str(k): v for k, v in spec['keys'].items()})
            if not value['authenticated']:
                continue
            stat = checks[phase][src]
            key = str(value['key_id'])
            stat['keys'][key] = stat['keys'].get(key, 0) + 1
            stat['valid' if value['valid'] else 'bad'] += 1
    return checks


def assess(report, records, windows, spec, *, configs, digests):
    """KC-01/02 remain strict; independent KC-03..06 trials are separate."""
    addresses = {spec['nodes'][n]['address'] for n in NODES}
    profiles = {phase: keychain_wire.window(records, addresses,
                span['start'], span['end']) for phase, span in windows.items()}
    report['windows'] = windows
    report['wire'] = profiles
    report['digest_evidence'] = digests

    def stable(name):
        state = windows.get(name, {})
        return 'error' not in state and bool(state.get('observed_peers')) and \
            all(state['observed_peers'].values()) and \
            bool(state.get('observed_routes')) and \
            all(state['observed_routes'].values())

    def verified(phase, key):
        if phase not in windows or phase not in digests:
            return False
        for src in addresses:
            stat = digests[phase].get(src, {})
            wire = profiles[phase][src]
            if (stat.get('bad') or stat.get('valid', 0) < 2 or
                stat.get('keys', {}).get(str(key), 0) < 2 or
                wire['bad_checksums']):
                return False
        return True

    def acks(phase, key):
        span = windows.get(phase, {})
        complete = True
        for node in NODES:
            src = spec['nodes'][node]['address']
            peer = spec['nodes']['csr2' if node == 'csr1' else 'csr1']['address']
            value = keychain_wire.route_acks(records, src, peer,
                span.get('start', float('inf')),
                span.get('end', float('-inf')), expected_key=key)
            report.setdefault('route_acks', {}).setdefault(phase, {})[node] = value
            complete = complete and value['route_updates'] > 0 and value['acknowledged'] > 0
        return complete

    direct = stable('direct') and verified('direct', 0) and all(
        'authentication mode hmac-sha-256 ' in configs.get(('direct', node), '') and
        f'authentication key-chain {spec["keychain"]}' not in
        configs.get(('direct', node), '')
        for node in NODES)
    direct = direct and acks('direct', 0)
    report['objectives']['KC-01'] = result('PASS' if direct else 'FAIL',
        finding='DIRECT_SHA256_RTP_AND_RIB')

    matching = stable('matching') and verified('matching', 17) and all(
        'authentication mode hmac-sha-256 ' in configs.get(('matching', node), '') and
        f'authentication key-chain {spec["keychain"]}' in
        configs.get(('matching', node), '') for node in NODES)
    matching = matching and acks('matching', 17)
    report['objectives']['KC-02'] = result('PASS' if matching else 'FAIL',
        finding='KEYCHAIN_SHA256_RTP_AND_RIB')


def execute(lab, report, spec):
    experiments = Experiment(lab, report, spec)
    pcaps = {n: lab.artifacts / f'{n}-sha256-keychain.pcap' for n in NODES}
    markers = {n: lab.artifacts / f'{n}-sha256-keychain.capture.json' for n in NODES}
    started = []
    records = []
    digests = {}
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
                    digests = digest_evidence(pcaps[node], experiments.windows, spec)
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
                   configs=configs, digests=digests)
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
