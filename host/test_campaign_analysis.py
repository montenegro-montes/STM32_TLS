"""Offline CSV aggregation boundaries for saved campaign captures."""
import csv
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign_analysis import analyze_campaign_folder, display_path, output_paths
import test_client_metrics as metric_fixtures


class CampaignAnalysisTests(unittest.TestCase):
    def test_display_path_preserves_symlink_location(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'artifacts' / 'results' / 'secret.keylog'
            target.parent.mkdir(parents=True)
            target.write_text('keylog')
            link = root / 'artifacts' / 'pcap' / 'attempt.keylog'
            link.parent.mkdir(parents=True)
            link.symlink_to(target)
            self.assertEqual(display_path(link, root), 'artifacts/pcap/attempt.keylog')

    def test_folder_keeps_warmup_and_error_but_statistics_use_accepted_measured_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pcap_dir = root / 'pcap' / ('campaign-' + 'a' * 16)
            pcap_dir.mkdir(parents=True)
            record_dir = root / 'artifacts' / 'measurement' / ('campaign-' + 'a' * 16)
            record_dir.mkdir(parents=True)
            attempts = []
            results = []
            for phase, number, duration in (('warmup', 1, 100), ('measured', 1, 10),
                                            ('measured', 2, 30), ('measured', 3, 50)):
                name = f"campaign-{'a' * 16}-{phase}-{number:04d}"
                (pcap_dir / (name + '.pcap')).write_bytes(b'pcap')
                if number != 3:
                    (pcap_dir / (name + '.keylog')).write_text('keylog')
                index = len(attempts)
                verdict=metric_fixtures.report()
                fragment=metric_fixtures.fragment([metric_fixtures.row(kind=3,result=0,
                    end_tick=duration,end_cycle=duration*80000)])
                (record_dir / (name + '-host.json')).write_text(json.dumps({
                    'attempt_id': name, 'campaign_id': 'a' * 16,
                    'campaign_phase': phase, 'campaign_index': index,
                    'confirmed_boot_id':verdict['boot_id'],'client_verdict':verdict,
                    'bridge_events':[dict(event='client_metrics',attempt_id=name,fragment=fragment)]}))
                attempts.append({'attempt_id': name, 'phase': phase, 'index': index})
                results.append({'attempt_id': name, 'phase': phase, 'index': index,
                                'scenario_passed': True, 'handshake_success': True,
                                'duration_ms': duration})
            (record_dir / 'campaign.json').write_text(json.dumps({
                'kind': 'tls-campaign', 'campaign': {'campaign_id': 'a' * 16},
                'results': results}))
            report = root / 'report.csv'
            captures_path, statistics_path = output_paths(report)
            def analyze(argv, *, return_result):
                return {'status': 'PASS', 'case': 'x509', 'group': 'P-256',
                        'scenario': 'valid', 'packets': {'total': {'packets': 2}},
                        'timing': {'intervals_ns': {'total_handshake': 1000}},
                        'target_timing': None, 'certificate': {'count': 1,
                        'leaf_der_bytes': 5, 'chain_der_bytes': 5},
                        'handshake_messages': []}
            with patch('tls_pcap_analyzer.ROOT', root), patch(
                    'campaign_analysis.analyze_acquisition', return_value={'status': 'AVAILABLE', 'acquisition_energy_j': 3.2}):
                self.assertEqual(analyze_campaign_folder(pcap_dir, report, analyze), 1)
            with captures_path.open(newline='') as stream:
                measurements = list(csv.DictReader(stream))
            with statistics_path.open(newline='') as stream:
                statistics_rows = list(csv.DictReader(stream))
            self.assertNotIn('metric', measurements[0])
            self.assertNotIn('pcap', statistics_rows[0])
            campaign_rows = [row for row in statistics_rows if row['row_type'] == 'campaign']
            self.assertEqual(len(campaign_rows), 1)
            self.assertEqual(campaign_rows[0]['campaign_acquisition_energy_j'], '3.2')
            self.assertEqual(sum(bool(row['campaign_acquisition_energy_j']) for row in statistics_rows), 1)
            self.assertEqual(len(measurements), 4)
            self.assertTrue(all(row['host_record'].startswith('artifacts/measurement/')
                                for row in measurements if row['host_record']))
            self.assertEqual(sum(row['statistic_eligible'] == 'True' for row in measurements), 2)
            self.assertEqual(next(row for row in measurements if row['attempt_id'].endswith('0003'))['analysis_status'], 'ERROR')
            summary = next(row for row in statistics_rows if row['metric'] == 'stm32_campaign_connect_duration_ms')
            self.assertEqual(summary['sample_count'], '2')
            self.assertEqual(float(summary['mean']), 20)
            self.assertEqual(float(summary['min']), 10)
            self.assertEqual(float(summary['max']), 30)
            operation=next(row for row in statistics_rows if row['metric']=='stm32_op_ecdhe_keygen_duration_ns')
            self.assertEqual(operation['sample_count'],'2')
            self.assertEqual(float(operation['mean']),20000000)
            self.assertEqual(len(measurements),4)
            self.assertTrue(all(row['operation_status']=='AVAILABLE' for row in measurements))
            with self.assertRaises(FileExistsError):
                with patch('tls_pcap_analyzer.ROOT', root), patch(
                        'campaign_analysis.analyze_acquisition', return_value={'status': 'AVAILABLE', 'acquisition_energy_j': 3.2}):
                    analyze_campaign_folder(pcap_dir, report, analyze)


if __name__ == '__main__':
    unittest.main()
