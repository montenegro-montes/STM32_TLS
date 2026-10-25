"""Protocol checks for the operator. No instrument is opened by these tests."""
import csv
import io
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from stlink_v3pwr import AsciiSamples, STLinkCapture, clean_line, engineering_value


class InstrumentProtocolTests(unittest.TestCase):

    def test_automatic_calibration_warning_preserves_gap_and_continues(self):
        output = io.StringIO()
        decoder = AsciiSamples(20000, 3.3, csv.writer(output))
        for line in ('1780-05', 'RecID: 19467 after Calib', '1788-05',
                     '', 'warning: An automatic calibration has been done',
                     '', 'stlp > 1784-05', 'end', 'summary beg', 'summary end'):
            decoder.feed(clean_line((line + '\r\n').encode()))
        rows = list(csv.reader(io.StringIO(output.getvalue())))
        self.assertEqual([int(row[0]) for row in rows], [0, 19467, 19468])
        self.assertEqual(decoder.count, 3)
        self.assertEqual(decoder.missing, 19466)
        self.assertEqual(decoder.next_id, 19469)
        self.assertTrue(decoder.ended)
        self.assertTrue(decoder.summary_done)

    def test_unknown_warning_and_instrument_error_still_fail(self):
        for line in ('warning: unexpected instrument condition', 'error calibration failed'):
            decoder = AsciiSamples(20000, 3.3, csv.writer(io.StringIO()))
            with self.subTest(line=line), self.assertRaises(ValueError):
                decoder.feed(line)


    def test_reset_is_idle_only_and_never_arms_capture(self):
        capture = STLinkCapture(Path('/unused'), '/dev/cu.fake')
        capture.prepared = True
        capture.info['voltage_reference_v'] = 3.3
        with patch.object(capture, '_query', side_effect=['on', 'on', '3300m']), \
                patch.object(capture, '_command', return_value='ack targrst 100m') as command, \
                patch('stlink_v3pwr.time.sleep'):
            result = capture.reset_target()
        command.assert_called_once_with('targrst 100m')
        self.assertTrue(result['supply_restored'])
        self.assertFalse(capture.start_requested)
        capture.start_requested = True
        with patch.object(capture, '_command') as command:
            with self.assertRaisesRegex(ValueError, 'idle meter'):
                capture.reset_target()
        command.assert_not_called()

    def test_reset_requires_supply_restoration(self):
        capture = STLinkCapture(Path('/unused'), '/dev/cu.fake')
        capture.prepared = True
        capture.info['voltage_reference_v'] = 3.3
        with patch.object(capture, '_query', side_effect=['on', 'off']), \
                patch.object(capture, '_command'), patch('stlink_v3pwr.time.sleep'):
            with self.assertRaisesRegex(ValueError, 'not restored'):
                capture.reset_target()
        self.assertFalse(capture.info['target_reset']['supply_restored'])

    def test_default_start_keeps_software_trigger_and_waits_for_samples(self):
        capture = STLinkCapture(Path('/unused'), '/dev/cu.fake')
        capture.prepared = True
        capture.info['voltage_reference_v'] = 3.3
        capture.decoder = SimpleNamespace(ended=False)
        worker = Mock()
        with patch.object(capture, '_query', side_effect=['on', '3300m']), \
                patch.object(capture, '_command') as command, \
                patch.object(capture, '_send'), \
                patch.object(capture.first, 'wait', return_value=True) as first_wait, \
                patch.object(capture.armed, 'wait', side_effect=AssertionError('Software needs no arm wait')), \
                patch('stlink_v3pwr.threading.Thread', return_value=worker):
            capture.start()
        self.assertIn('trigsrc sw', [call.args[0] for call in command.call_args_list])
        first_wait.assert_called_once_with(5)
        self.assertTrue(capture.info['acquisition_started'])

    def test_hardware_start_waits_for_arm_ack_not_for_gpio_samples(self):
        capture = STLinkCapture(Path('/unused'), '/dev/cu.fake', trigger_mode='hardware')
        capture.prepared = True
        capture.info['voltage_reference_v'] = 3.3
        capture.decoder = SimpleNamespace(ended=False)
        worker = Mock()
        worker.start.side_effect = capture.armed.set
        with patch.object(capture, '_query', side_effect=['on', '3300m']), \
                patch.object(capture, '_command') as command, \
                patch.object(capture, '_send') as send, \
                patch.object(capture.first, 'wait', side_effect=AssertionError('GPIO has not fired')), \
                patch('stlink_v3pwr.threading.Thread', return_value=worker):
            capture.start()
        self.assertIn('trigsrc hw', [call.args[0] for call in command.call_args_list])
        send.assert_called_once_with('start')
        self.assertFalse(capture.first.is_set())
        self.assertFalse(capture.info['acquisition_started'])

    def test_idle_vout_off_is_scoped_verified_and_never_starts_capture(self):
        for initial, final in (('on', 'off'), ('off', 'off'), ('on', 'on')):
            with self.subTest(initial=initial, final=final), tempfile.TemporaryDirectory() as folder:
                capture = STLinkCapture(Path(folder) / 'power', '/dev/cu.fake')
                with patch.dict('sys.modules', {'serial': SimpleNamespace(Serial=Mock(return_value=Mock()))}), \
                        patch.object(capture, '_command', side_effect=lambda command, *args: \
                                     'ack apiver: 1' if command == 'apiver' else 'ack ' + command) as commands, \
                        patch.object(capture, '_query', side_effect=[initial, '3300m', initial, final]):
                    if final == 'off':
                        info = capture.power_off_vout()
                        self.assertEqual(info['vout_state_after_power_off'], 'off')
                    else:
                        with self.assertRaisesRegex(ValueError, 'did not report OFF'):
                            capture.power_off_vout()
                    issued = [call.args[0] for call in commands.call_args_list]
                    self.assertEqual(issued.count('pwr vout off'), int(initial == 'on'))
                    self.assertFalse(any(command in issued for command in
                                         ('pwr off', 'pwr vaux off', 'pwr vout on', 'start', 'stop')))
                    self.assertFalse(capture.start_requested)
                    capture.stop()

    def test_vout_control_rejects_an_active_acquisition(self):
        capture = STLinkCapture(Path('/unused'), '/dev/cu.fake')
        capture.start_requested = True
        with patch.object(capture, 'prepare') as prepare:
            with self.assertRaisesRegex(ValueError, 'idle instrument session'):
                capture.power_off_vout()
        prepare.assert_not_called()

    def test_supply_preflight_does_not_start_capture(self):
        with tempfile.TemporaryDirectory() as folder:
            capture = STLinkCapture(Path(folder) / 'power', '/dev/cu.fake')
            def reply(command, expected=None):
                return {'whoami': 'ack STLINK-V3PWR 003F00393333511134333831',
                        'version': 'ack version: test', 'apiver': 'ack apiver: 1',
                        'htc': 'ack htc'}[command]
            with patch.dict('sys.modules', {'serial': SimpleNamespace(Serial=Mock(return_value=Mock()))}), \
                    patch.object(capture, '_command', side_effect=reply) as commands, \
                    patch.object(capture, '_query', side_effect=['on', '3300m']):
                info = capture.prepare()
                self.assertTrue(capture.prepared)
                self.assertFalse(capture.start_requested)
                self.assertEqual(capture.decoder.count, 0)
                self.assertEqual(info['voltage_reference_v'], 3.3)
                self.assertEqual([call.args[0] for call in commands.call_args_list],
                                 ['whoami', 'version', 'apiver', 'htc'])
                capture.stop()

    def test_supply_off_stops_before_waiting_for_board(self):
        with tempfile.TemporaryDirectory() as folder:
            capture = STLinkCapture(Path(folder) / 'power', '/dev/cu.fake')
            with patch.dict('sys.modules', {'serial': SimpleNamespace(Serial=Mock(return_value=Mock()))}), \
                    patch.object(capture, '_command', side_effect=lambda command, *args: \
                                 'ack apiver: 1' if command == 'apiver' else 'ack ' + command), \
                    patch.object(capture, '_query', side_effect=['off', '3300m']):
                with self.assertRaisesRegex(ValueError, 'activation was not confirmed'):
                    capture.prepare()
                self.assertTrue(capture.closed)
                self.assertFalse(capture.start_requested)
                self.assertEqual(capture.info['vout_state_before_run'], 'off')

    def test_confirmed_activation_enables_only_vout_and_verifies_state(self):
        for final_state in ('on', 'off'):
            with self.subTest(final_state=final_state), tempfile.TemporaryDirectory() as folder:
                capture = STLinkCapture(Path(folder) / 'power', '/dev/cu.fake')
                confirm = Mock(return_value=True)
                with patch.dict('sys.modules', {'serial': SimpleNamespace(Serial=Mock(return_value=Mock()))}), \
                        patch.object(capture, '_command', side_effect=lambda command, *args: \
                                     'ack apiver: 1' if command == 'apiver' else 'ack ' + command) as commands, \
                        patch.object(capture, '_query', side_effect=['off', '3300m', final_state]):
                    if final_state == 'on':
                        info = capture.prepare(confirm_power_on=confirm)
                        self.assertTrue(info['vout_enabled_by_runner'])
                        self.assertEqual(info['vout_state_after_prepare'], 'on')
                        capture.stop()
                    else:
                        with self.assertRaisesRegex(ValueError, 'did not report ON'):
                            capture.prepare(confirm_power_on=confirm)
                    confirm.assert_called_once_with(3.3)
                    issued = [call.args[0] for call in commands.call_args_list]
                    self.assertEqual(issued.count('pwr vout on'), 1)
                    self.assertNotIn('pwr on', issued)
                    self.assertNotIn('pwr vaux on', issued)
                    self.assertFalse(capture.start_requested)

    def test_documented_units_and_prompt(self):
        self.assertAlmostEqual(engineering_value('6409-07'), 0.0006409)
        self.assertAlmostEqual(engineering_value('3300m'), 3.3)
        self.assertEqual(clean_line(b'stlp > ack start\r\n'), 'ack start')
        for value in ('nan', '-1', '1e-3', '6409-999', 'bogus'):
            with self.assertRaises(ValueError):
                engineering_value(value)

    def test_record_gap_is_retained_without_interpolation(self):
        output = io.StringIO()
        decoder = AsciiSamples(10000, 3.3, csv.writer(output))
        for line in ('ack start', '6409-07', 'RecID 5', '1000-06',
                     'end', 'summary beg', 'sample count: 2', 'summary end'):
            decoder.feed(line)
        rows = list(csv.reader(io.StringIO(output.getvalue())))
        self.assertEqual([r[0] for r in rows], ['0', '5'])
        self.assertEqual(decoder.missing, 4)
        self.assertTrue(decoder.ended and decoder.summary_done)
        self.assertEqual(float(rows[1][1]), 0.0005)

    def test_errors_power_loss_and_backwards_ids_fail(self):
        for line in ('error: voltage drop', 'pwr off', 'unrecognized metadata', 'RecID -1'):
            decoder = AsciiSamples(10000, 3.3, csv.writer(io.StringIO()))
            with self.assertRaises(ValueError):
                decoder.feed(line)
        decoder = AsciiSamples(10000, 3.3, csv.writer(io.StringIO()))
        decoder.feed('1000-06')
        with self.assertRaises(ValueError):
            decoder.feed('RecID 0')

    def test_calibration_record_marker_preserves_gap_and_continues(self):
        output = io.StringIO()
        decoder = AsciiSamples(10000, 3.3, csv.writer(output))
        decoder.feed('1000-06')
        self.assertFalse(decoder.feed('RecID: 5 after Calib'))
        decoder.feed('1000-06')
        rows = list(csv.reader(io.StringIO(output.getvalue())))
        self.assertEqual([r[0] for r in rows], ['0', '5'])
        self.assertEqual(decoder.missing, 4)
        self.assertEqual(decoder.count, 2)


if __name__ == '__main__':
    unittest.main()
