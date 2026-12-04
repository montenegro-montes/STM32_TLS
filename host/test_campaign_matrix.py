"""Prepared isolated checkpoint/cleanup checks; no Docker, board or real artifacts."""
import json
import io
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import campaign_matrix as matrix


class MatrixRecoveryTests(unittest.TestCase):
    def test_default_plan_has_36_unique_configurations_and_nine_pq_x509(self):
        plan = matrix.campaign_plan()
        self.assertEqual(len(plan), 36)
        self.assertEqual(len({(slot['signature'], slot['case']) for slot in plan}), 36)
        pq_x509 = [slot for slot in plan if slot['case'] == 'x509' and
                   slot['signature'].startswith(('ML-DSA-', 'SLH-DSA-'))]
        self.assertEqual(len(pq_x509), 9)
        self.assertTrue(all('repetition' not in slot for slot in plan))

    def test_mldsa_special_plan_has_twelve_campaigns_with_local_a1_variants(self):
        plan=matrix.campaign_plan(True)
        self.assertEqual(len(plan),12)
        self.assertEqual({slot['scenario'] for slot in plan},{15,16,17,18})
        self.assertEqual({slot['signature'] for slot in plan},
                         {'ML-DSA-44','ML-DSA-65','ML-DSA-87'})

    def test_full_and_special_plan_keeps_baselines_and_adds_twelve_cases(self):
        baseline=matrix.campaign_plan()
        plan=matrix.campaign_plan(full_and_special=True)
        self.assertEqual(len(plan),48)
        self.assertEqual(plan[:36],baseline)
        self.assertEqual(len({(slot['signature'],slot['case']) for slot in plan}),48)
        self.assertEqual({slot['scenario'] for slot in plan[36:]},{15,16,17,18})

    def slot(self):
        return dict(campaign_id='0123456789abcdef',case='x509',scenario=11,
                    signature='P-256/SHA-256',status='interrupted')

    def test_cleanup_removes_only_interrupted_slot_and_keeps_completed_inputs(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(matrix,'ROOT',Path(temporary)):
            root=Path(temporary);artifacts=root/'artifacts'
            (artifacts/'matrix').mkdir(parents=True)
            slot=self.slot();name,measurement,pcap=matrix.slot_paths(slot)
            for folder in (measurement,pcap,artifacts/'results'/(name+'-warmup-0001'),
                           artifacts/'measurement'/'campaign-other',artifacts/'calibration',
                           artifacts/'signature-fixtures'):
                folder.mkdir(parents=True);(folder/'keep').write_text('data')
            checkpoint=artifacts/'matrix/state.json';state={}
            with patch('builtins.input',return_value='RESUME'):
                matrix.erase_partial(slot,checkpoint,state)
            self.assertFalse(measurement.exists());self.assertFalse(pcap.exists())
            self.assertFalse((artifacts/'results'/(name+'-warmup-0001')).exists())
            for folder in ('measurement/campaign-other','calibration','signature-fixtures'):
                self.assertEqual((artifacts/folder/'keep').read_text(),'data')
            self.assertEqual(json.loads(checkpoint.read_text())['discarded_attempts'][0]['campaign_id'],slot['campaign_id'])

    def test_cancel_and_symlink_refuse_deletion(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(matrix,'ROOT',Path(temporary)):
            root=Path(temporary);slot=self.slot();_,measurement,pcap=matrix.slot_paths(slot)
            measurement.mkdir(parents=True)
            checkpoint=root/'state.json'
            with patch('builtins.input',return_value=''):
                with self.assertRaises(ValueError):matrix.erase_partial(slot,checkpoint,{})
            self.assertTrue(measurement.is_dir());self.assertFalse(checkpoint.exists())
            pcap.parent.mkdir(parents=True);pcap.symlink_to(measurement,target_is_directory=True)
            with self.assertRaises(ValueError):matrix.erase_partial(slot,checkpoint,{})
            self.assertTrue(measurement.is_dir())

    def test_complete_requires_every_requested_index_and_success(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(matrix,'ROOT',Path(temporary)):
            slot=self.slot();_,directory,_=matrix.slot_paths(slot);directory.mkdir(parents=True)
            context=dict(firmware_sha256='elfhash',warmups=0,handshakes=2)
            report=dict(status='complete',power=dict(mode='automatic',status='complete',capture=dict(complete=True,acquisition_started=True,end_received=True,summary_received=True,missing_samples=0,samples=10)),firmware_sha256='elfhash',signature_profile=slot['signature'],
                        campaign=dict(campaign_id=slot['campaign_id'],choice=11,warmups=0,handshakes=2),
                        results=[dict(index=i,scenario_passed=True,handshake_success=True) for i in range(2)])
            path=directory/'campaign.json';path.write_text(json.dumps(report))
            self.assertTrue(matrix.completed(slot,context))
            report['power']['capture']['missing_samples']=1
            path.write_text(json.dumps(report));self.assertFalse(matrix.completed(slot,context))
            report['power']['capture']['missing_samples']=0
            report['power']['capture']['end_received']=False
            path.write_text(json.dumps(report));self.assertFalse(matrix.completed(slot,context))
            report['power']['capture']['end_received']=True
            report['results'][1]['index']=0;path.write_text(json.dumps(report))
            self.assertFalse(matrix.completed(slot,context))
            report['results'][1]['index']=1;report['results'][1]['handshake_success']=False
            path.write_text(json.dumps(report));self.assertFalse(matrix.completed(slot,context))
            report['firmware_sha256']='changed';path.write_text(json.dumps(report))
            self.assertFalse(matrix.completed(slot,context))

    def test_board_only_completion_requires_explicit_no_meter_mode_and_all_attempts(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(matrix,'ROOT',Path(temporary)):
            slot=self.slot();_,directory,_=matrix.slot_paths(slot);directory.mkdir(parents=True)
            context=dict(firmware_sha256='elfhash',warmups=1,handshakes=2,
                         forwarded_options=['--baud','115200','--no-meter'])
            report=dict(status='complete',power=dict(mode='manual',status='not_requested',capture=None,error=None),
                        firmware_sha256='elfhash',signature_profile=slot['signature'],
                        campaign=dict(campaign_id=slot['campaign_id'],choice=11,warmups=1,handshakes=2),
                        results=[dict(index=i,scenario_passed=True,handshake_success=True) for i in range(3)])
            path=directory/'campaign.json';path.write_text(json.dumps(report))
            self.assertTrue(matrix.completed(slot,context))
            self.assertFalse(matrix.completed(slot,dict(context,forwarded_options=['--baud','115200'])))
            for invalid_power in (dict(mode='manual',status='partial'),
                                  dict(mode='automatic',status='complete'),
                                  dict(mode='manual',status='not_requested',capture={'complete':True})):
                report['power']=invalid_power;path.write_text(json.dumps(report))
                self.assertFalse(matrix.completed(slot,context))
            report['power']=dict(mode='manual',status='not_requested')
            report['results'].pop();path.write_text(json.dumps(report))
            self.assertFalse(matrix.completed(slot,context))

    def test_dry_run_forwards_no_meter_to_all_36_campaigns(self):
        output=io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(matrix.run_matrix(['--dry-run','--no-meter','--baud','115200']),0)
        commands=output.getvalue().splitlines()
        self.assertEqual(len(commands),36)
        self.assertTrue(all('--no-meter' in command and '--baud 115200' in command
                            for command in commands))


if __name__ == '__main__':
    unittest.main()
