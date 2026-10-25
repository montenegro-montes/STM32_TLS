"""Offline contracts for explicitly selected empirical synchronization fits."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from sync_adjustment import load_adjustment, validate_capture


class AdjustmentTests(unittest.TestCase):
    def test_hash_rate_and_actual_capture_identity_are_required(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);(root/'power').mkdir()
            sample=root/'power/current.csv';sample.write_text('record_id,time_s,current_a\n0,0,0.01\n')
            digest=hashlib.sha256(sample.read_bytes()).hexdigest()
            capture=dict(sample_rate_hz=20000,trigger_mode='hardware',complete=True,
                end_received=True,missing_samples=0,error=None,identity='meter-one',firmware='v1',
                voltage_reference_v=3.3,files={'current.csv':dict(sha256=digest)})
            fit=dict(status='PROVISIONAL',mapping='sample_time_s = offset_s + scale * mcu_elapsed_s',
                offset_s=0,scale=1.00056,max_residual_s=0.0002,matched_edges=11)
            data=dict(schema=1,kind='cpu-load-sync-calibration',status='PROVISIONAL',sample_rate_hz=20000,
                fit=fit,capture=capture,sample_sha256=digest,pattern=dict(core_clock_hz=80000000),
                clock_reference=dict(lse_msi_enabled=True))
            source=root/'calibration.json';source.write_text(json.dumps(data))
            adjustment,raw=load_adjustment(source,20000)
            self.assertEqual(hashlib.sha256(raw).hexdigest(),adjustment['source_sha256'])
            power=dict(mode='automatic',capture=dict(capture,campaign_anchor=dict(core_clock_hz=80000000)))
            validate_capture(adjustment,power,True)
            with self.assertRaises(ValueError):validate_capture(adjustment,power,False)
            power['capture']['identity']='other-meter'
            with self.assertRaises(ValueError):validate_capture(adjustment,power,True)
            with self.assertRaises(ValueError):load_adjustment(source,10000)
            sample.write_text('changed')
            with self.assertRaisesRegex(ValueError,'hash mismatch'):load_adjustment(source,20000)
