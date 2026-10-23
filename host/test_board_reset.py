"""Prepared reset-order and stale-READY checks; no serial or hardware access."""
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from board_reset import BoardReset


class BoardResetTests(unittest.TestCase):
    def test_no_meter_and_manual_mode_send_no_reset(self):
        capture = SimpleNamespace(reset_target=Mock())
        for meter, automatic in ((None, True), (capture, False)):
            gate = BoardReset(meter, automatic)
            self.assertTrue(gate.advance({}))
        capture.reset_target.assert_not_called()

    def test_reset_sent_once_and_old_ready_does_not_allow_capture(self):
        capture = SimpleNamespace(reset_target=Mock(return_value={'supply_restored': True}))
        gate = BoardReset(capture, True)
        old = dict(runtime_ready_id='old', runtime_ready_monotonic=9)
        with patch('board_reset.time.monotonic', return_value=10):
            self.assertFalse(gate.advance(old))
            self.assertFalse(gate.advance(old))
            self.assertFalse(gate.advance(dict(runtime_ready_id='new', runtime_ready_monotonic=9)))
            self.assertTrue(gate.advance(dict(runtime_ready_id='new', runtime_ready_monotonic=10.1)))
            self.assertTrue(gate.advance({}))
        capture.reset_target.assert_called_once_with()
        self.assertTrue(gate.info['fresh_ready_confirmed'])

    def test_no_new_boot_requests_manual_recovery_without_another_pulse(self):
        capture = SimpleNamespace(reset_target=Mock(return_value={}))
        gate = BoardReset(capture, True)
        old = dict(runtime_ready_id='old', runtime_ready_monotonic=9)
        with patch('board_reset.time.monotonic', return_value=10):
            self.assertFalse(gate.advance(old))
        with patch('board_reset.time.monotonic', return_value=19):
            self.assertFalse(gate.advance(old))
            self.assertTrue(gate.manual_prompted)
            self.assertTrue(gate.advance(dict(runtime_ready_id='manual-new', runtime_ready_monotonic=19)))
        capture.reset_target.assert_called_once_with()
        self.assertEqual(gate.info['result'], 'manual-recovery')

    def test_command_failure_still_requires_a_new_ready(self):
        capture = SimpleNamespace(reset_target=Mock(side_effect=ValueError('unsupported command')))
        gate = BoardReset(capture, True)
        with patch('board_reset.time.monotonic', return_value=10):
            self.assertFalse(gate.advance(dict(runtime_ready_id='old', runtime_ready_monotonic=9)))
            self.assertFalse(gate.advance(dict(runtime_ready_id='old', runtime_ready_monotonic=11)))
            self.assertTrue(gate.advance(dict(runtime_ready_id='new', runtime_ready_monotonic=11)))
        self.assertIn('unsupported command', gate.info['command_error'])


if __name__ == '__main__':
    unittest.main()
