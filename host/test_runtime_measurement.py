"""Offline checks for the reset-selection IPC and normalized capture handling.

Prepared for the operator; no serial, Docker, board or meter is opened.
"""
import json
from pathlib import Path
import tempfile
import time
import unittest

from runtime_control import RuntimeControl, READY, SELECT, SELECT_ACK, SYNC_PROBE, SYNC_PROBE_ACK
from uart_frames import Decoder, encode
from measurement_capture import integrate_marker_csv, preserve_capture


class RuntimeSelectionTests(unittest.TestCase):
    def test_reset_bound_one_shot(self):
        with tempfile.TemporaryDirectory() as folder:
            control = RuntimeControl(Path(folder) / 'selection.json')
            control.issue_selection('attempt-a', '0011223344556677', 6, time.monotonic() + 10)
            self.assertIsNone(control.take_selection('8899aabbccddeeff'))
            self.assertEqual(control.take_selection('0011223344556677')['choice'], 6)
            self.assertIsNone(control.take_selection('0011223344556677'))

    def test_expired_and_revoked_are_not_consumed(self):
        with tempfile.TemporaryDirectory() as folder:
            control = RuntimeControl(Path(folder) / 'selection.json')
            control.issue_selection('a', '0011223344556677', 1, time.monotonic() + 10)
            item = control.read()
            item['deadline_monotonic'] = time.monotonic() - 1
            control.write(item)
            self.assertIsNone(control.take_selection('0011223344556677'))
            control.issue_selection('b', '0011223344556677', 10, time.monotonic() + 10)
            control.revoke()
            self.assertIsNone(control.take_selection('0011223344556677'))

    def test_fragmented_control_frame_and_crc(self):
        nonce = bytes.fromhex('007e227d44556677')
        for kind, payload in ((READY, nonce + bytes((1, 3, 255, 0))),
                              (SELECT, nonce + bytes((1, 10))),
                              (SELECT_ACK, nonce + bytes((1, 10))),
                              (SYNC_PROBE, nonce + bytes((1,))),
                              (SYNC_PROBE_ACK, nonce + bytes((1,))),
                              (SELECT, nonce + bytes((1, 10, 1))),
                              (SELECT_ACK, nonce + bytes((1, 10, 1)))):
            packet = encode(kind, payload)
            decoder = Decoder()
            frames = []
            for value in packet:
                frames += decoder.feed(bytes((value,)))
            self.assertEqual(frames, [(kind, payload)])
            damaged = bytearray(packet)
            damaged[-3] ^= 1
            self.assertEqual(Decoder().feed(damaged), [])


class CaptureTests(unittest.TestCase):
    def sample_file(self, folder, body):
        source = Path(folder) / 'capture.csv'
        source.write_text('time_s,current_a,voltage_v,marker\n' + body)
        return source

    def test_sampled_marker_energy_and_uncertainty(self):
        with tempfile.TemporaryDirectory() as folder:
            source = self.sample_file(folder, '0,2,3,0\n1,2,3,1\n2,2,3,1\n3,2,3,0\n')
            result = integrate_marker_csv(source)
            self.assertEqual(result['energy_j'], 12)
            self.assertEqual(result['duration_s'], 2)
            self.assertEqual(result['start_edge_uncertainty_s'], 1)

    def test_incomplete_and_multiple_pulses_are_rejected(self):
        for body in ('0,1,3,1\n1,1,3,0\n',
                     '0,1,3,0\n1,1,3,1\n',
                     '0,1,3,0\n1,1,3,1\n2,1,3,0\n3,1,3,1\n4,1,3,0\n'):
            with tempfile.TemporaryDirectory() as folder:
                with self.assertRaises(ValueError):
                    integrate_marker_csv(self.sample_file(folder, body))

    def test_raw_file_survives_missing_alignment(self):
        with tempfile.TemporaryDirectory() as folder:
            source = self.sample_file(folder, '0,1,3,0\n1,1,3,1\n2,1,3,0\n')
            output = Path(folder) / 'run'
            output.mkdir()
            result = preserve_capture(output, source, False, True, True)
            self.assertIsNone(result['energy_j'])
            self.assertEqual(Path(result['path']).read_bytes(), source.read_bytes())
            with self.assertRaises(FileExistsError):
                preserve_capture(output, source, False, True, True)


if __name__ == '__main__':
    unittest.main()
