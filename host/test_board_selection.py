"""Board selection with synthetic port inventories; no devices are opened."""
from contextlib import redirect_stdout
from io import StringIO
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scenario_menu import wait_for_board


def port(device, meter=False):
    return SimpleNamespace(device=device, vid=0x0483,
                           pid=0x3757 if meter else 0x374E,
                           description='STLINK-V3PWR' if meter else 'STM32 STLink',
                           product='', serial_number='meter' if meter else 'board')


class BoardSelectionTests(unittest.TestCase):
    def select(self, available, explicit=None, metadata=None, answers=()):
        args = SimpleNamespace(board_wait=1, port=explicit, startup_usb_roles=metadata or {})
        inventory = SimpleNamespace(comports=lambda: available)
        with redirect_stdout(StringIO()), patch('scenario_menu.ask', side_effect=answers) as ask:
            # Expire the wait after one inventory scan when no board matches.
            with patch('scenario_menu.time.monotonic', side_effect=[0, 0, 2]), \
                    patch('scenario_menu.time.sleep'):
                selected = wait_for_board(args, inventory)
        return selected, ask

    def test_reported_nucleo_is_selected_without_prompt_or_meter_probe(self):
        available = [port('/dev/cu.usbmodem1102', True),
                     port('/dev/cu.usbmodem1105', True), port('/dev/cu.usbmodem103')]
        with patch('stlink_ports.query_power_identity') as probe:
            for inventory in (available, list(reversed(available))):
                selected, ask = self.select(inventory)
                self.assertEqual(selected, '/dev/cu.usbmodem103')
                ask.assert_not_called()
            probe.assert_not_called()

    def test_multiple_boards_require_selection_excluding_meter(self):
        selected, ask = self.select([port('/dev/meter', True), port('/dev/a'), port('/dev/b')],
                                    answers=['2'])
        self.assertEqual(selected, '/dev/b')
        ask.assert_called_once()

    def test_unknown_meter_roles_are_not_guessed_as_board(self):
        selected, _ = self.select([port('/dev/m1', True), port('/dev/m2', True)], answers=['q'])
        self.assertIsNone(selected)

    def test_explicit_board_path_is_preserved(self):
        selected, ask = self.select([port('/dev/a'), port('/dev/b')], explicit='/dev/b')
        self.assertEqual(selected, '/dev/b')
        ask.assert_not_called()

    def test_identified_meter_uart_is_available_when_no_separate_board(self):
        selected, _ = self.select([port('/dev/uart', True), port('/dev/pwr', True)],
                                 metadata={'/dev/uart': {'interface': 1}, '/dev/pwr': {'interface': 4}})
        self.assertEqual(selected, '/dev/uart')

    def test_separate_board_preferred_over_identified_meter_uart(self):
        selected, _ = self.select([port('/dev/uart', True), port('/dev/board')],
                                 metadata={'/dev/uart': {'interface': 1}})
        self.assertEqual(selected, '/dev/board')
