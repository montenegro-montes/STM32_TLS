"""Offline checks for proxy application pacing and unshaped Docker legs."""
import unittest
from unittest.mock import patch
from tempfile import TemporaryDirectory

from mtu_rtt_configure import netem_options, verify
from mtu_rtt_lab import NetworkLab


IMAGE = 'sha256:' + 'a' * 64


class RateConfigurationTests(unittest.TestCase):
    def test_no_qdisc_rate_on_relay_paced_link(self):
        lab = NetworkLab(1500, 0, IMAGE, '/tmp/stm32-rate-test',
                         down_kbps=26, up_kbps=62)
        commands = []
        lab.call = lambda command, timeout=30: commands.append(command) or 'qdisc noqueue 0: root'
        lab._shape('proxy', 'eth1')
        self.assertEqual(len(commands), 1)
        self.assertEqual(commands[0][-4:], ['qdisc', 'show', 'dev', 'eth1'])
        self.assertEqual(netem_options(25, 1000),
                         ['netem', 'limit', '1000', 'delay', '25ms'])
        with self.assertRaisesRegex(ValueError, 'both downlink and uplink'):
            NetworkLab(1500, 0, IMAGE, '/tmp/stm32-rate-test', down_kbps=26)

    def test_verify_rejects_residual_rate_qdisc(self):
        with patch('mtu_rtt_configure.run', side_effect=[
                '[{"mtu": 1500}]', 'qdisc noqueue 0: root']):
            verify('eth0', 1500, 0)
        with patch('mtu_rtt_configure.run', side_effect=[
                '[{"mtu": 1500}]', 'qdisc tbf 1: root rate 26Kbit']):
            with self.assertRaisesRegex(ValueError, 'Unexpected shaping qdisc'):
                verify('eth0', 1500, 0)

    def test_rate_capture_uses_client_facing_interface(self):
        with TemporaryDirectory() as directory:
            lab = NetworkLab(1500, 0, IMAGE, directory,
                             down_kbps=26, up_kbps=62)
            lab.client_interface = 'eth0'
            lab.proxy_interface = 'eth1'
            captures = []
            lab._start_capture = lambda namespace, interface, path: captures.append(
                (namespace, interface, path.name))
            lab.start_capture('server', 'attempt')
            self.assertEqual(captures[0][:2], ('server', 'eth0'))
            self.assertEqual(captures[1][:2], (lab.proxy, 'eth0'))
            self.assertEqual(captures[1][2], 'attempt-proxy-client-link.pcap')


if __name__ == '__main__':
    unittest.main()
