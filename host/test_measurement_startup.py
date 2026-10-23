"""Prepared startup flow checks using synthetic ports; no instrument is opened."""
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from reset_measurement_menu import configure_meter_at_startup


class StartupTests(unittest.TestCase):
    def settings(self):
        return SimpleNamespace(functional_only=False, meter_backend='stlink-v3pwr',
                               port=None, meter_port=None)

    def test_detected_pair_needs_no_question(self):
        args = self.settings()
        ports = [SimpleNamespace(device=name, vid=0x0483, product='STLINK-V3PWR',
                                 description='STLINK-V3PWR') for name in ('/dev/cu.a', '/dev/cu.b')]
        metadata = {name: dict(interface=interface, serial='same', location=1)
                    for name, interface in (('/dev/cu.a', 1), ('/dev/cu.b', 4))}
        with patch('reset_measurement_menu.macos_stlink_ports', return_value=(metadata, None)), \
                patch('reset_measurement_menu.ask') as ask:
            self.assertTrue(configure_meter_at_startup(args, SimpleNamespace(comports=lambda: ports)))
        ask.assert_not_called()
        self.assertEqual((args.port, args.meter_port), ('/dev/cu.a', '/dev/cu.b'))

    def test_missing_meter_can_continue_without_energy(self):
        args = self.settings()
        with patch('reset_measurement_menu.macos_stlink_ports', return_value=({}, 'No interfaces')), \
                patch('reset_measurement_menu.ask', return_value='3'):
            self.assertTrue(configure_meter_at_startup(args, SimpleNamespace(comports=lambda: [])))
        self.assertTrue(args.functional_only)
        self.assertIsNone(args.meter_port)

    def test_missing_meter_can_quit_before_tls(self):
        with patch('reset_measurement_menu.macos_stlink_ports', return_value=({}, None)), \
                patch('reset_measurement_menu.ask', return_value='q'):
            self.assertFalse(configure_meter_at_startup(self.settings(), SimpleNamespace(comports=lambda: [])))

    def test_manual_selection_uses_available_port(self):
        args = self.settings()
        port = SimpleNamespace(device='/dev/cu.power', vid=0x0483, pid=0x3757,
                               product='STLINK-V3PWR', description='STLINK-V3PWR')
        with patch('reset_measurement_menu.macos_stlink_ports', return_value=({}, None)), \
                patch('reset_measurement_menu.discover_power_roles', return_value=({}, {})), \
                patch('reset_measurement_menu.ask', side_effect=['2', '1']):
            self.assertTrue(configure_meter_at_startup(args, SimpleNamespace(comports=lambda: [port])))
        self.assertEqual(args.meter_port, '/dev/cu.power')

    def test_no_meter_flag_skips_instrument_discovery(self):
        args = self.settings()
        args.functional_only = True
        with patch('reset_measurement_menu.macos_stlink_ports') as discovery:
            self.assertTrue(configure_meter_at_startup(args, None))
        discovery.assert_not_called()


if __name__ == '__main__':
    unittest.main()
