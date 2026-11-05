"""Prepared tests for nominal GPIO-origin energy and scientific limits."""
import csv
from decimal import Decimal
from pathlib import Path
import tempfile
import unittest

from phase_energy import analyze_phase_energy, integrate_phase_windows, phase_windows


class PhaseEnergyTests(unittest.TestCase):
    def test_detailed_short_span_has_null_energy_and_resolved_span_reuses_samples(self):
        record,metadata=self.records()
        record['client_metrics']=dict(status='AVAILABLE',spans=[
            dict(id=0,operation='signature_verify_api',duration_ns=50000,
                 start=dict(target_tick_ms=1,target_cycle32=1000),
                 end=dict(target_tick_ms=1,target_cycle32=1050)),
            dict(id=1,operation='ecdhe_keygen',duration_ns=2000000,
                 start=dict(target_tick_ms=1,target_cycle32=1000),
                 end=dict(target_tick_ms=3,target_cycle32=3000))])
        windows,missing=phase_windows(record,metadata,0.005)
        self.assertEqual(windows['ecdhe_keygen@0001'],windows['tls_handshake'])
        self.assertIsNone(missing['signature_verify_api@0000']['energy_j'])
        self.assertIn('resolution',missing['signature_verify_api@0000']['reason'])

    def test_reconnect_trace_separates_two_connections_and_releases(self):
        record, metadata = self.records()
        metadata['sample_rate_hz'] = 10000
        report = record['client_verdict']
        report['mode'] = 17
        report['points'] = [dict(event=name, target_tick_ms=ms,
                                 target_cycle32=ms * 1000)
            for name, ms in (('energy_sync', 0), ('time_ready', 1),
                             ('authority_begin', 1), ('authority_end', 3),
                             ('connect_begin', 3), ('local_free_begin', 4),
                             ('local_free_end', 5), ('time_ready', 6),
                             ('authority_begin', 6), ('authority_end', 8),
                             ('connect_begin', 8), ('connect_end', 11),
                             ('checks_end', 12), ('local_free_begin', 13),
                             ('local_free_end', 14))]
        windows, _ = phase_windows(record, metadata, 0.016)
        self.assertEqual(windows['tls_handshake'],
                         (Decimal('0.003'), Decimal('0.011')))
        self.assertEqual(windows['reconnect_transaction_inclusive'], windows['tls_handshake'])
        self.assertEqual(windows['initial_attempt_until_release'],
                         (Decimal('0.003'), Decimal('0.005')))
        self.assertEqual(windows['retry_tls_handshake'],
                         (Decimal('0.008'), Decimal('0.011')))
        self.assertEqual(windows['local_release_inclusive'],
                         (Decimal('0.013'), Decimal('0.014')))
        self.assertEqual(windows['authority_load'],
                         (Decimal('0.001'), Decimal('0.003')))
        self.assertEqual(windows['authority_load_retry'],
                         (Decimal('0.006'), Decimal('0.008')))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'current.csv'
            with path.open('w', newline='') as output:
                writer = csv.writer(output)
                writer.writerow(('record_id', 'time_s', 'current_a', 'voltage_reference_v'))
                for index in range(161):
                    writer.writerow((index, index / 10000, 1, 2))
            result = analyze_phase_energy(record, metadata, path, 0.016)
        self.assertEqual(result['status'], 'ESTIMATED')
        self.assertAlmostEqual(result['tls_energy_j'], 0.016)
        self.assertIn('Two-connection recovery', result['tls_energy_scope'])
        report['points'].append(dict(event='connect_begin', target_tick_ms=15,
                                     target_cycle32=15000))
        with self.assertRaisesRegex(ValueError, 'Ambiguous duplicate'):
            phase_windows(record, metadata, 0.016)
        report['points'].pop()
        report['points'][7]['target_tick_ms'] = 2
        report['points'][7]['target_cycle32'] = 2000
        with self.assertRaisesRegex(ValueError, 'Out-of-order two-attempt'):
            phase_windows(record, metadata, 0.016)

    def test_explicit_clock_mapping_preserves_original_windows(self):
        record,metadata=self.records()
        original,_=phase_windows(record,metadata,0.005)
        adjusted,_=phase_windows(record,metadata,0.005,dict(offset_s=0.0002,scale=1.001))
        self.assertEqual(original['tls_handshake'],(Decimal('0.001'),Decimal('0.003')))
        self.assertEqual(adjusted['tls_handshake'],(Decimal('0.001201'),Decimal('0.003203')))
        again,_=phase_windows(record,metadata,0.005)
        self.assertEqual(original,again)

    def test_gap_invalidates_only_overlapping_windows(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'current.csv'
            with path.open('w',newline='') as output:
                writer=csv.writer(output)
                writer.writerow(('record_id','time_s','current_a','voltage_reference_v'))
                for i in (0,1,4,5):writer.writerow((i,i/1000,1,2))
            result=integrate_phase_windows(path,{
                'before':(Decimal('0'),Decimal('0.001')),
                'gap':(Decimal('0.001'),Decimal('0.004')),
                'after':(Decimal('0.004'),Decimal('0.005'))},1000,2)
            self.assertEqual(result['before']['energy_j'],0.002)
            self.assertEqual(result['after']['energy_j'],0.002)
            self.assertEqual(result['gap']['status'],'UNAVAILABLE')
            self.assertIsNone(result['gap']['energy_j'])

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
