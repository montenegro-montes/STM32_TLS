"""Offline regression checks for interruption recovery."""
import csv
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mtu_rtt_resume


class ResumeTests(unittest.TestCase):
    def test_integral_ack_medians_are_backed_up_before_normalizing(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            path = folder/'a-attempts.csv'
            with path.open('w', newline='') as output:
                writer = csv.DictWriter(output, ['server_data_ack_median_ns'])
                writer.writeheader()
                writer.writerows({'server_data_ack_median_ns': '56000.0'} for _ in range(105))
            original = path.read_bytes()
            mtu_rtt_resume.normalize_saved_ack_medians(
                {'slots': [{'status': 'complete', 'campaign_id': 'a'}]}, folder)
            with path.open(newline='') as source:
                values = [row['server_data_ack_median_ns'] for row in csv.DictReader(source)]
            self.assertEqual(values, ['56000'] * 105)
            backups = list(folder.glob('a-attempts.csv.before-resume-*.bak'))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_bytes(), original)

    def test_partial_condition_gets_new_id_without_removing_artifacts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            folder = root/'artifacts/mtu-rtt'
            folder.mkdir(parents=True)
            measurement = root/'partial-campaign'
            measurement.mkdir()
            (measurement/'campaign.json').write_text(json.dumps(
                {'status': 'starting', 'results': [{}] * 40}))
            journal = folder/'matrix-test.json'
            journal.write_text(json.dumps({'slots': [
                {'status': 'running', 'campaign_id': 'old-id'}]}))
            with patch.object(mtu_rtt_resume, 'ROOT', root), patch.object(
                    mtu_rtt_resume, 'validate_inputs'), patch.object(
                    mtu_rtt_resume, 'artifacts', return_value=(measurement, None)):
                state = mtu_rtt_resume.recover(journal)
            self.assertEqual(state['slots'][0]['status'], 'pending')
            self.assertNotEqual(state['slots'][0]['campaign_id'], 'old-id')
            self.assertEqual(state['slots'][0]['retained_partial_campaigns'][0]['result_count'], 40)
            self.assertTrue((measurement/'campaign.json').is_file())
            self.assertEqual(len(list(folder.glob('matrix-test.json.before-recovery-*.bak'))), 1)

    def test_finished_acquisition_retains_partial_analysis_csv(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            folder = root/'artifacts/mtu-rtt'
            folder.mkdir(parents=True)
            measurement = root/'finished-campaign'
            measurement.mkdir()
            (measurement/'campaign.json').write_text(json.dumps(
                {'status': 'complete', 'results': [{}] * 105}))
            attempts = folder/'finished-id-attempts.csv'
            attempts.write_text('partial analysis\n')
            journal = folder/'matrix-test.json'
            journal.write_text(json.dumps({'slots': [
                {'status': 'running', 'campaign_id': 'finished-id'}]}))
            with patch.object(mtu_rtt_resume, 'ROOT', root), patch.object(
                    mtu_rtt_resume, 'validate_inputs'), patch.object(
                    mtu_rtt_resume, 'artifacts', return_value=(measurement, None)):
                state = mtu_rtt_resume.recover(journal)
            self.assertEqual(state['slots'][0]['campaign_id'], 'finished-id')
            self.assertFalse(attempts.exists())
            backups = list(folder.glob('finished-id-attempts.csv.before-resume-*.bak'))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(), 'partial analysis\n')


if __name__ == '__main__':
    unittest.main()
