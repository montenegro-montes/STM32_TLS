"""Prepared optional-mode/fallback checks. No serial, GPIO, Docker or meter calls."""
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from gpio_sync import PowerStart
from runtime_control import RuntimeControl, SYNC_CAPABILITY


class FakeCapture:
    def __init__(self):
        self.first = threading.Event()
        self.info = {}
        self.starts = 0
        self.replacement = None

    def start(self):
        self.starts += 1

    def check(self):
        pass

    def software_fallback(self, reason):
        self.replacement = FakeCapture()
        self.replacement.info['sync_fallback_reason'] = reason
        return self.replacement


class OptionalSyncTests(unittest.TestCase):
    def state(self):
        return dict(runtime_ready_id='0011223344556677', runtime_capabilities=SYNC_CAPABILITY)

    def test_default_software_and_no_meter_do_not_request_gpio(self):
        bridge = SimpleNamespace(runtime_control=Mock())
        for capture in (FakeCapture(), None):
            start = PowerStart(capture, False, 'attempt', 100)
            self.assertTrue(start.advance(bridge, self.state()))
            self.assertTrue(start.advance(bridge, self.state()))
            self.assertFalse(start.hardware)
            if capture:
                self.assertEqual(capture.starts, 1)
        bridge.runtime_control.issue_probe.assert_not_called()

    def test_old_firmware_falls_back_before_tls_selection(self):
        capture = FakeCapture()
        start = PowerStart(capture, True, 'attempt', 100)
        bridge = SimpleNamespace(runtime_control=Mock())
        state = self.state()
        state['runtime_capabilities'] = 0
        self.assertTrue(start.advance(bridge, state))
        self.assertFalse(start.hardware)
        self.assertEqual(start.capture, capture.replacement)
        bridge.runtime_control.issue_probe.assert_not_called()

    def test_no_meter_ignores_an_enabled_gpio_request(self):
        bridge = SimpleNamespace(runtime_control=Mock())
        start = PowerStart(None, True, 'attempt', 100)
        self.assertTrue(start.advance(bridge, self.state()))
        self.assertFalse(start.requested)
        self.assertFalse(start.hardware)
        bridge.runtime_control.issue_probe.assert_not_called()

    def test_wired_probe_requires_matching_ack_and_samples(self):
        capture = FakeCapture()
        start = PowerStart(capture, True, 'attempt', 100)
        bridge = SimpleNamespace(runtime_control=Mock())
        state = self.state()
        with patch('gpio_sync.time.monotonic', return_value=10):
            self.assertFalse(start.advance(bridge, state))
        bridge.runtime_control.issue_probe.assert_called_once_with('attempt', state['runtime_ready_id'], 100)
        state['runtime_probe_ack'] = dict(attempt_id='attempt', ready_id=state['runtime_ready_id'], monotonic=10.1)
        with patch('gpio_sync.time.monotonic', return_value=10.2):
            self.assertFalse(start.advance(bridge, state))
            capture.info['first_sample_received_monotonic_ns'] = 10_100_000_000
            capture.first.set()
            self.assertTrue(start.advance(bridge, state))
        self.assertTrue(start.hardware)
        self.assertEqual(capture.info['synchronization']['origin_event'], 'energy_sync')

    def test_missing_cable_falls_back_with_no_tls_command(self):
        capture = FakeCapture()
        start = PowerStart(capture, True, 'attempt', 100)
        bridge = SimpleNamespace(runtime_control=Mock())
        with patch('gpio_sync.time.monotonic', return_value=10):
            self.assertFalse(start.advance(bridge, self.state()))
        with patch('gpio_sync.time.monotonic', return_value=14):
            self.assertTrue(start.advance(bridge, self.state()))
        self.assertFalse(start.hardware)
        self.assertEqual(start.capture.starts, 1)
        bridge.runtime_control.issue_selection.assert_not_called()

    def test_probe_ipc_is_reset_bound_and_one_shot(self):
        import time
        with tempfile.TemporaryDirectory() as temp:
            control = RuntimeControl(Path(temp) / 'control.json')
            control.issue_probe('attempt', '0011223344556677', time.monotonic() + 10)
            self.assertIsNone(control.take_selection('8899aabbccddeeff'))
            self.assertEqual(control.take_selection('0011223344556677')['command'], 'sync_probe')
            self.assertIsNone(control.take_selection('0011223344556677'))

    def test_board_ack_without_meter_samples_reports_reference_wiring(self):
        capture = FakeCapture()
        start = PowerStart(capture, True, 'attempt', 100)
        bridge = SimpleNamespace(runtime_control=Mock())
        state = self.state()
        with patch('gpio_sync.time.monotonic', return_value=10):
            self.assertFalse(start.advance(bridge, state))
        state['runtime_probe_ack'] = dict(attempt_id='attempt', ready_id=state['runtime_ready_id'], monotonic=10.1)
        with patch('gpio_sync.time.monotonic', return_value=14):
            self.assertTrue(start.advance(bridge, state))
        self.assertTrue(start.info['probe_ack_confirmed'])
        self.assertFalse(start.info['current_samples_received'])
        self.assertIn('TVCC', start.info['fallback_reason'])
        bridge.runtime_control.issue_selection.assert_not_called()


if __name__ == '__main__':
    unittest.main()
