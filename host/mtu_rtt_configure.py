"""Configure and verify only the dedicated Docker server-facing interface."""
import json
import re
import socket
import subprocess
import sys


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def interface_for(host):
    destination = socket.gethostbyname(host)
    route = json.loads(run('ip', '-j', 'route', 'get', destination))[0]
    return route['dev']


def netem_options(delay, limit):
    options = ['netem', 'limit', str(limit)]
    if delay:
        options += ['delay', f'{delay:g}ms']
    return options


def verify(dev, mtu, delay):
    value = json.loads(run('ip', '-j', 'link', 'show', 'dev', dev))[0]['mtu']
    if value != mtu:
        raise ValueError(f'MTU {value} != {mtu}')
    qdisc = run('tc', 'qdisc', 'show', 'dev', dev)
    observed_delay = re.search(r'\bdelay\s+([0-9.]+)ms\b', qdisc)
    if delay and ('netem' not in qdisc or observed_delay is None or
                  abs(float(observed_delay[1])-delay) > 0.001):
        raise ValueError('RTT half-delay not applied: ' + qdisc)
    if not delay and any(kind in qdisc for kind in ('netem', 'tbf', 'qdisc fq ')):
        raise ValueError('Unexpected shaping qdisc in RTT-zero condition')


def main():
    command, *args = sys.argv[1:]
    if command == 'interface':
        print(interface_for(args[0]))
        return
    dev, mtu, delay = args[0], int(args[1]), float(args[2])
    limit = int(args[3]) if len(args) > 3 else 1000
    if not 1 <= limit <= 10000:
        raise ValueError('Invalid queue limit')
    if command == 'shape':
        run('ethtool', '-K', dev, 'tso', 'off', 'gso', 'off', 'gro', 'off')
        if delay:
            run('tc', 'qdisc', 'replace', 'dev', dev, 'root',
                *netem_options(delay, limit))
        verify(dev, mtu, delay)
    elif command == 'verify':
        verify(dev, mtu, delay)
    else:
        raise ValueError('Unknown network configuration command')


if __name__ == '__main__':
    main()
