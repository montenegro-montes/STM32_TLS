"""Isolated Docker path for bridge-to-server MTU and symmetric RTT experiments.

The host UART bridge reaches a published proxy port. Only the proxy/server
Docker network is shaped and captured; no macOS interface is changed.
"""
import json
from pathlib import Path
import re
import statistics
import subprocess
import time
import uuid


class NetworkLab:
    def __init__(self, mtu, rtt_ms, image, directory, *, down_kbps=None,
                 up_kbps=None, queue_limit_packets=1000):
        if mtu not in (1280, 1500) or rtt_ms not in (0, 50, 100, 150, 200, 250, 300):
            raise ValueError('Unsupported MTU/RTT condition')
        if not re.fullmatch(r'sha256:[0-9a-f]{64}', image):
            raise ValueError('Pin the local network-tools image by immutable sha256 ID')
        if (down_kbps is None) != (up_kbps is None):
            raise ValueError('Specify both downlink and uplink rates')
        if down_kbps is not None and (not 1 <= down_kbps <= 1000000 or
                                       not 1 <= up_kbps <= 1000000):
            raise ValueError('Network rates must be 1..1000000 kbit/s')
        if down_kbps is not None and rtt_ms:
            raise ValueError('Rate shaping currently requires RTT 0')
        if not 1 <= queue_limit_packets <= 10000:
            raise ValueError('Queue limit must be 1..10000 packets')
        self.mtu, self.rtt_ms, self.image = mtu, rtt_ms, image
        self.down_kbps, self.up_kbps = down_kbps, up_kbps
        self.queue_limit_packets = queue_limit_packets
        self.directory = Path(directory)
        self.tag = uuid.uuid4().hex[:12]
        self.ingress_network = 'stm32-mtu-ingress-' + self.tag
        self.server_network = 'stm32-mtu-server-' + self.tag
        self.proxy = 'stm32-mtu-proxy-' + self.tag
        self.server_alias = 'stm32-mtu-server'
        self.created = []
        self.active_captures = []
        self.proxy_capture_path = None
        self.rtt_probe = None

    @staticmethod
    def call(command, timeout=30):
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        if result.returncode:
            raise RuntimeError('Network laboratory command failed: ' +
                               ' '.join(command[:4]) + ': ' + result.stderr[-1000:])
        return result.stdout.strip()

    def start(self):
        try:
            self.call(['docker', 'network', 'create', self.ingress_network])
            self.created.append(('network', self.ingress_network))
            self.call(['docker', 'network', 'create', '--opt',
                       f'com.docker.network.driver.mtu={self.mtu}', self.server_network])
            self.created.append(('network', self.server_network))
            proxy_command = ['docker', 'run', '--detach', '--name', self.proxy,
                       '--cap-add', 'NET_ADMIN', '--network', self.ingress_network,
                       '-p', '127.0.0.1:4443:4443', self.image,
                       'python3', '/opt/stm32-mtu/proxy.py',
                       '--listen', '0.0.0.0:4443', '--upstream', self.server_alias + ':4443']
            if self.down_kbps is not None:
                proxy_command += ['--down-kbps', str(self.down_kbps),
                                  '--up-kbps', str(self.up_kbps)]
            self.call(proxy_command)
            self.created.append(('container', self.proxy))
            self.call(['docker', 'network', 'connect', self.server_network, self.proxy])
            ingress_gateway = self.call(['docker', 'network', 'inspect', '--format',
                '{{(index .IPAM.Config 0).Gateway}}', self.ingress_network])
            self.client_interface = self.call(['docker', 'exec', self.proxy, 'python3',
                '/opt/stm32-mtu/configure.py', 'interface', ingress_gateway])
            if not re.fullmatch(r'[A-Za-z0-9_.-]+', self.client_interface):
                raise ValueError('Unexpected proxy client-facing interface')
            if self.down_kbps is not None:
                self.call(['docker', 'exec', self.proxy, 'ethtool', '-K',
                           self.client_interface, 'tso', 'off', 'gso', 'off', 'gro', 'off'])
            # Resolve the server-facing interface by network gateway before
            # the server container exists, never by assumed eth0/eth1 order.
            gateway = self.call(['docker', 'network', 'inspect', '--format',
                '{{(index .IPAM.Config 0).Gateway}}', self.server_network])
            interface = self.call(['docker', 'exec', self.proxy, 'python3',
                '/opt/stm32-mtu/configure.py', 'interface', gateway])
            if not re.fullmatch(r'[A-Za-z0-9_.-]+', interface):
                raise ValueError('Unexpected proxy server-facing interface')
            self.proxy_interface = interface
            self.call(['docker', 'exec', self.proxy, 'ethtool', '-K', interface,
                       'tso', 'off', 'gso', 'off', 'gro', 'off'])
            self._shape(self.proxy, interface)
            self._verify_mtu(self.proxy, interface)
            self.call(['docker', 'exec', self.proxy, 'python3',
                       '/opt/stm32-mtu/configure.py', 'verify', interface,
                       str(self.mtu), str(self.rtt_ms / 2)])
            self.proxy_qdisc = self.call(['docker', 'exec', self.proxy,
                                          'tc', 'qdisc', 'show', 'dev', interface])
        except BaseException:
            self.stop()
            raise

    def _shape(self, container, interface):
        if self.rtt_ms:
            command = ['docker', 'exec', container, 'tc', 'qdisc', 'replace',
                       'dev', interface, 'root', 'netem', 'limit',
                       str(self.queue_limit_packets)]
            command += ['delay', f'{self.rtt_ms / 2:g}ms']
            self.call(command)
        elif self._has_qdisc(container, interface):
            self.call(['docker', 'exec', container, 'tc', 'qdisc', 'del',
                       'dev', interface, 'root'])

    def _has_qdisc(self, container, interface):
        output = self.call(['docker', 'exec', container,
                            'tc', 'qdisc', 'show', 'dev', interface])
        return 'netem' in output or 'tbf' in output or 'qdisc fq ' in output

    def _verify_mtu(self, container, interface):
        output = self.call(['docker', 'exec', container, 'ip', '-j',
                            'link', 'show', 'dev', interface])
        observed = json.loads(output)[0]['mtu']
        if observed != self.mtu:
            raise RuntimeError(f'MTU mismatch on {container}/{interface}: {observed} != {self.mtu}')
        return observed

    def prepare_server(self, server):
        # The server image need not contain iproute2. A short-lived tools
        # container enters its network namespace to configure and verify it.
        prefix = ['docker', 'run', '--rm', '--network', 'container:' + server,
                  '--cap-add', 'NET_ADMIN', self.image]
        self.call(prefix + ['python3', '/opt/stm32-mtu/configure.py', 'shape',
                            'eth0', str(self.mtu), str(self.rtt_ms / 2),
                            str(self.queue_limit_packets)])
        self.call(prefix + ['python3', '/opt/stm32-mtu/configure.py', 'verify',
                            'eth0', str(self.mtu), str(self.rtt_ms / 2)])
        self.server_qdisc = self.call(['docker', 'run', '--rm',
            '--network', 'container:' + server, self.image,
            'tc', 'qdisc', 'show', 'dev', 'eth0'])
        if self.rtt_probe is None:
            output = self.call(['docker', 'exec', self.proxy, 'ping', '-n',
                                '-c', '7', '-i', '0.2', '-W', '2', self.server_alias], timeout=20)
            samples = [float(value) for value in re.findall(r'\btime=([0-9.]+)\s*ms', output)]
            if len(samples) < 5:
                raise RuntimeError('RTT probe received fewer than five replies')
            median = statistics.median(samples)
            tolerance = 10 if self.rtt_ms == 0 else max(15, self.rtt_ms * 0.2)
            if abs(median - self.rtt_ms) > tolerance:
                raise RuntimeError(f'Observed RTT {median:g} ms differs from configured {self.rtt_ms} ms')
            self.rtt_probe = dict(samples_ms=samples, median_ms=median,
                                  configured_rtt_ms=self.rtt_ms,
                                  scope='ICMP proxy-to-server private Docker link; proxy relay pacing excluded')

    def _start_capture(self, namespace, interface, path):
        capture = 'stm32-mtu-capture-' + uuid.uuid4().hex[:12]
        self.call(['docker', 'run', '--detach', '--name', capture,
                   '--network', 'container:' + namespace, '--cap-add', 'NET_RAW',
                   '-v', str(self.directory.resolve()) + ':/capture', self.image,
                   'tcpdump', '-i', interface, '-p', '-n', '-s', '0', '-U',
                   '-w', '/capture/' + path.name, 'tcp port 4443'])
        self.active_captures.append((capture, path))
        for _ in range(30):
            log_result = subprocess.run(['docker', 'logs', capture], capture_output=True,
                                        text=True, timeout=10)
            logs = log_result.stdout + log_result.stderr
            if 'listening on' in logs:
                return
            time.sleep(0.1)
        raise RuntimeError('TCP capture did not report readiness: ' + capture)

    def start_capture(self, server, attempt_id):
        if self.active_captures:
            raise RuntimeError('A server-side capture is already active')
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = self.directory / (attempt_id + '-server-link.pcap')
        if path.exists():
            raise FileExistsError(path)
        self.proxy_capture_path = None
        try:
            self._start_capture(server, 'eth0', path)
            if self.down_kbps is not None:
                proxy_path = self.directory / (attempt_id + '-proxy-client-link.pcap')
                if proxy_path.exists():
                    raise FileExistsError(proxy_path)
                self._start_capture(self.proxy, self.client_interface, proxy_path)
                self.proxy_capture_path = proxy_path
            return path
        except BaseException:
            self.stop_capture()
            raise

    def arm_proxy(self):
        """Wait for the captured upstream TCP handshake before board permission."""
        response = self.call(['docker', 'exec', self.proxy, 'python3',
                              '/opt/stm32-mtu/proxy.py', '--arm'], timeout=20)
        if response != 'READY':
            raise RuntimeError('Proxy did not confirm upstream TCP readiness')
        return dict(upstream_tcp_ready=True,
                    ready_monotonic_ns=time.monotonic_ns(),
                    scope='before board TLS permission')

    def stop_capture(self):
        captures, self.active_captures = self.active_captures, []
        errors = []
        for capture, path in reversed(captures):
            try:
                self.call(['docker', 'stop', '--time', '3', capture], timeout=10)
                result = subprocess.run(['docker', 'logs', capture], capture_output=True,
                                        text=True, timeout=10)
                logs = result.stdout + result.stderr
                match = re.search(r'(?m)^(\d+) packets dropped by kernel$', logs)
                status = dict(complete=result.returncode == 0 and match is not None,
                              kernel_drops=int(match[1]) if match else None,
                              log=logs[-3000:])
                path.with_suffix('.json').write_text(json.dumps(status, indent=2)+'\n')
                if not status['complete'] or status['kernel_drops']:
                    errors.append('Capture incomplete or dropped packets: ' + str(path))
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                errors.append(str(exc))
            finally:
                try:
                    self.call(['docker', 'rm', capture])
                except (RuntimeError, subprocess.TimeoutExpired) as exc:
                    errors.append(str(exc))
        if errors:
            raise RuntimeError('; '.join(errors))

    def qdisc_stats(self, server):
        """Read cumulative counters before tearing down the server namespace."""
        proxy = self.call(['docker', 'exec', self.proxy, 'tc', '-s', 'qdisc',
                           'show', 'dev', self.proxy_interface])
        server_stats = self.call(['docker', 'run', '--rm', '--network',
                                  'container:' + server, self.image,
                                  'tc', '-s', 'qdisc', 'show', 'dev', 'eth0'])
        return {'proxy_egress': proxy, 'server_egress': server_stats}

    def stop(self):
        errors = []
        try:
            self.stop_capture()
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            errors.append(str(exc))
        for kind, name in reversed(self.created):
            command = ['docker', 'rm', '--force', name] if kind == 'container' else ['docker', 'network', 'rm', name]
            try:
                self.call(command)
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                errors.append(str(exc))
        self.created.clear()
        if errors:
            raise RuntimeError('Network laboratory cleanup incomplete: ' + '; '.join(errors))
