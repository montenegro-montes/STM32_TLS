"""Offline physical-integration and evidence-association checks; no hardware calls."""
from copy import deepcopy
import csv
import json
from pathlib import Path
import tempfile
import unittest

from acquisition_analysis import analyze_acquisition, file_identity, integrate_current_csv


class AcquisitionTests(unittest.TestCase):
    def campaign_fixture(self, root):
        pcap, directory, record, record_path = self.fixture(root)
        cid = 'ab'*8
        captured = record.pop('power_capture')
        captured['campaign_id'] = cid
        (directory/'capture.json').write_text(json.dumps(captured))
        record.update(campaign_id=cid, campaign_index=1, campaign_phase='measured')
        campaign = dict(kind='tls-campaign', campaign=dict(campaign_id=cid),
                        attempts=[dict(attempt_id=record['attempt_id'], index=1, phase='measured')],
                        power=dict(mode='automatic', status='complete', capture=captured))
        (root/'campaign.json').write_text(json.dumps(campaign))
        record_path.write_text(json.dumps(record))
        return pcap, directory, record, record_path, campaign

    def test_campaign_current_is_discovered_without_assigning_it_to_the_handshake(self):
        with tempfile.TemporaryDirectory() as temp:
            pcap, directory, record, record_path, campaign = self.campaign_fixture(Path(temp))
            result = analyze_acquisition(record, record_path, pcap)
            self.assertEqual(result['status'], 'AVAILABLE')
            self.assertEqual(result['association_scope'], 'campaign')
            self.assertAlmostEqual(result['acquisition_energy_j'], 0.008)
            self.assertIsNone(result['tls_energy_j'])
            self.assertFalse(result['tls_window_aligned'])
            self.assertTrue(result['warmups_included'])
            self.assertEqual(result['detailed']['status'], 'UNAVAILABLE')
            self.assertNotIn('power_capture', record)  # Input host evidence is unchanged.

    def test_campaign_mismatches_incomplete_capture_and_ambiguous_membership_fail_closed(self):
        for failure in ('identity', 'membership', 'duplicate', 'index', 'phase', 'incomplete', 'capture_identity'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                pcap, directory, record, record_path, campaign = self.campaign_fixture(root)
                if failure == 'identity': campaign['campaign']['campaign_id'] = 'cd'*8
                if failure == 'membership': campaign['attempts'] = []
                if failure == 'duplicate': campaign['attempts'] *= 2
                if failure == 'index': record['campaign_index'] = 2
                if failure == 'phase': record['campaign_phase'] = 'warmup'
                if failure == 'incomplete': campaign['power']['status'] = 'incomplete'
                if failure == 'capture_identity': campaign['power']['capture']['campaign_id'] = 'ef'*8
                (root/'campaign.json').write_text(json.dumps(campaign))
                result = analyze_acquisition(record, record_path, pcap)
                self.assertEqual(result['status'], 'UNAVAILABLE')
                self.assertIsNone(result['acquisition_energy_j'])

    def test_campaign_lookup_preserves_pcap_and_current_file_hash_checks(self):
        for target in ('pcap', 'csv', 'metadata'):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temp:
                pcap, directory, record, record_path, campaign = self.campaign_fixture(Path(temp))
                if target == 'pcap': pcap.write_bytes(b'changed pcap')
                if target == 'csv': (directory/'current.csv').write_text('changed samples')
                if target == 'metadata':
                    capture = json.loads((directory/'capture.json').read_text())
                    capture['campaign_id'] = 'ef'*8
                    (directory/'capture.json').write_text(json.dumps(capture))
                result = analyze_acquisition(record, record_path, pcap)
                self.assertEqual(result['status'], 'UNAVAILABLE')
                self.assertIsNone(result['acquisition_energy_j'])

    def test_software_fallback_storage_is_located_from_the_host_record(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            pcap, directory, record, record_path = self.fixture(root)
            moved = root / 'power-software-fallback'
            directory.rename(moved)
            record['power_capture'].update(storage_directory=moved.name, trigger_mode='software')
            (moved / 'capture.json').write_text(json.dumps(record['power_capture']))
            result = analyze_acquisition(record, record_path, pcap)
        self.assertEqual(result['status'], 'AVAILABLE')
        self.assertAlmostEqual(result['acquisition_energy_j'], 0.008)
        self.assertIsNone(result['tls_energy_j'])

    def samples(self, path, rows=None):
        rows = rows or [(0, '0', '1', '2'), (1, '0.001', '3', '2'),
                        (2, '0.002', '1', '2')]
        with path.open('w', newline='') as output:
            writer = csv.writer(output)
            writer.writerow(('record_id', 'time_s', 'current_a', 'voltage_reference_v'))
            writer.writerows(rows)

    def fixture(self, root):
        pcap = root / 'attempt-a0001.pcap'
        pcap.write_bytes(b'synthetic capture identity only')
        directory = root / 'power'
        directory.mkdir()
        self.samples(directory / 'current.csv')
        (directory / 'serial.raw').write_bytes(b'synthetic protocol evidence')
        (directory / 'commands.jsonl').write_text('{}\n')
        metadata = dict(backend='stlink-v3pwr-api1-ascii', sample_rate_hz=1000,
                        voltage_reference_v=2, samples=3, missing_samples=0,
                        complete=True, end_received=True, error=None,
                        acquisition_started=True, start_command_monotonic_ns=10,
                        stop_command_monotonic_ns=20,
                        files={name: file_identity(directory / name) for name in
                               ('current.csv', 'serial.raw', 'commands.jsonl')})
        (directory / 'capture.json').write_text(json.dumps(metadata))
        record = dict(attempt_id=pcap.stem, pcap={'sha256': file_identity(pcap)['sha256']},
                      power_capture=deepcopy(metadata))
        record_path = root / (pcap.stem + '-host.json')
        record_path.write_text(json.dumps(record))
        return pcap, directory, record, record_path

    def test_triangle_current_energy_and_time_weighted_mean(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'current.csv'
            self.samples(path)
            result = integrate_current_csv(path, 1000, 2, 3)
        # Three samples at 0/1/2 ms: charge = 4 mC; energy at 2 V = 8 mJ.
        self.assertAlmostEqual(result['acquisition_energy_j'], 0.008)
        self.assertAlmostEqual(result['integrated_duration_s'], 0.002)
        self.assertAlmostEqual(result['nominal_sample_coverage_s'], 0.003)
        self.assertAlmostEqual(result['current_mean_a'], 2)
        self.assertAlmostEqual(result['current_sample_mean_a'], 5 / 3)
        self.assertAlmostEqual(result['current_peak_a'], 3)
        self.assertAlmostEqual(result['power_mean_w'], 4)

    def test_complete_acquisition_has_energy_but_no_tls_energy(self):
        with tempfile.TemporaryDirectory() as temp:
            pcap, _, record, record_path = self.fixture(Path(temp))
            result = analyze_acquisition(record, record_path, pcap)
        self.assertEqual(result['status'], 'AVAILABLE')
        self.assertAlmostEqual(result['acquisition_energy_j'], 0.008)
        self.assertIsNone(result['tls_energy_j'])
        self.assertFalse(result['tls_window_aligned'])

    def test_incomplete_loss_and_unlinked_records_publish_no_energy(self):
        for key, value in (('complete', False), ('missing_samples', 1), ('end_received', False)):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as temp:
                pcap, directory, record, record_path = self.fixture(Path(temp))
                metadata = record['power_capture']
                metadata[key] = value
                (directory / 'capture.json').write_text(json.dumps(metadata))
                result = analyze_acquisition(record, record_path, pcap)
                self.assertEqual(result['status'], 'UNAVAILABLE')
                self.assertIsNone(result['acquisition_energy_j'])
        result = analyze_acquisition(None, None, 'unlinked.pcap')
        self.assertEqual(result['status'], 'UNAVAILABLE')

    def test_changed_csv_or_wrong_attempt_is_not_associated(self):
        with tempfile.TemporaryDirectory() as temp:
            pcap, directory, record, record_path = self.fixture(Path(temp))
            (directory / 'current.csv').write_text('changed')
            result = analyze_acquisition(record, record_path, pcap)
            self.assertEqual(result['status'], 'UNAVAILABLE')
            self.assertIn('SHA-256', result['reason'])
            record['attempt_id'] = 'another-attempt'
            self.assertIsNone(analyze_acquisition(record, record_path, pcap)['acquisition_energy_j'])

    def test_gaps_bad_times_nan_and_reference_changes_are_rejected(self):
        bad_rows = [
            [(0, '0', '1', '2'), (2, '0.002', '1', '2')],
            [(0, '0', '1', '2'), (1, '0.5', '1', '2')],
            [(0, '0', 'NaN', '2'), (1, '0.001', '1', '2')],
            [(0, '0', '1', '2'), (1, '0.001', '1', '3')]]
        for rows in bad_rows:
            with self.subTest(rows=rows), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / 'current.csv'
                self.samples(path, rows)
                with self.assertRaises((ValueError, ArithmeticError)):
                    integrate_current_csv(path, 1000, 2, len(rows))

    def test_zero_current_is_a_valid_zero_energy_measurement(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'current.csv'
            self.samples(path, [(0, '0', '0', '2'), (1, '0.001', '0', '2')])
            result = integrate_current_csv(path, 1000, 2, 2)
        self.assertEqual(result['acquisition_energy_j'], 0)


if __name__ == '__main__':
    unittest.main()
