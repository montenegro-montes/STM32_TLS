"""Prepared tests for nominal GPIO-origin energy and scientific limits."""
import csv
from decimal import Decimal
from pathlib import Path
import tempfile
import unittest

from phase_energy import analyze_phase_energy, integrate_phase_windows


class PhaseEnergyTests(unittest.TestCase):
    def sample_file(self, root):
        path = root / 'current.csv'
        with path.open('w', newline='') as output:
            writer = csv.writer(output)
            writer.writerow(('record_id', 'time_s', 'current_a', 'voltage_reference_v'))
            for i in range(6):
                writer.writerow((i, i / 1000, 1, 2))
        return path

    def records(self):
        sync = dict(profile='pf13-single-edge-v1', origin_event='energy_sync',
                    attempt_id='attempt', ready_id='nonce', probe_requested_host_monotonic=10,
                    probe_ack_host_monotonic=10.2, first_sample_received_monotonic_ns=10_100_000_000)
        metadata = dict(trigger_mode='hardware', synchronization=sync,
                        armed_ack_received_monotonic_ns=9_900_000_000,
                        first_sample_received_monotonic_ns=10_100_000_000,
                        sample_rate_hz=1000, voltage_reference_v=2)
        points = [dict(event=name, target_tick_ms=ms, target_cycle32=ms * 1000)
                  for name, ms in (('energy_sync', 0), ('time_ready', 1),
                                   ('connect_begin', 1), ('connect_end', 3), ('checks_end', 4))]
        record = dict(attempt_id='attempt', runtime_ready_id='nonce',
                      runtime_selection_ack=dict(attempt_id='attempt', ready_id='nonce', hardware_trigger=True),
                      gpio_sync={'synchronization': sync}, target_trace_complete=True,
                      client_verdict=dict(passed=True, overflow=False, cycle_counter_enabled=True,
                                          core_clock_hz=1_000_000, points=points))
        return record, metadata

    def test_constant_current_handshake_estimate_and_nested_windows(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self.sample_file(Path(temp))
            record, metadata = self.records()
            result = analyze_phase_energy(record, metadata, path, 0.005)
        self.assertEqual(result['status'], 'ESTIMATED')
        self.assertAlmostEqual(result['tls_energy_j'], 0.004)
        self.assertAlmostEqual(result['phases']['preparation_and_tls']['energy_j'], 0.006)
        self.assertFalse(result['nested_phases_additive'])
        self.assertFalse(result['trigger_latency_calibrated'])

    def test_software_wrong_identity_and_clock_wrap_have_no_detailed_energy(self):
        for mutation in ('software', 'identity', 'wrap'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as temp:
                path = self.sample_file(Path(temp))
                record, metadata = self.records()
                if mutation == 'software':
                    metadata['trigger_mode'] = 'software'
                elif mutation == 'identity':
                    record['runtime_ready_id'] = 'another-reset'
                else:
                    record['client_verdict']['points'][3]['target_cycle32'] = 100
                result = analyze_phase_energy(record, metadata, path, 0.005)
                self.assertEqual(result['status'], 'UNAVAILABLE')
                self.assertIsNone(result['tls_energy_j'])

    def test_fractional_sample_edges_use_linear_interpolation(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self.sample_file(Path(temp))
            result = integrate_phase_windows(path, {'window': (Decimal('0.0005'), Decimal('0.0025'))}, 1000, 2)
        self.assertAlmostEqual(result['window']['energy_j'], 0.004)


if __name__ == '__main__':
    unittest.main()
