"""Prepared offline calibration fit checks; never access a device."""
import csv
from pathlib import Path
import tempfile
import unittest
from sync_calibration import fit_current


class CalibrationTests(unittest.TestCase):
    def test_recovers_synthetic_offset_and_drift(self):
        pattern=dict(core_clock_hz=80000000,edges=[dict(level=1-i%2,
            target_tick_ms=i*1000,target_cycle32=i*80000000) for i in range(12)])
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'current.csv';rate=10000
            with path.open('w',newline='') as output:
                writer=csv.writer(output);writer.writerow(('record_id','time_s','current_a'))
                for n in range(120000):
                    mcu=(n/rate-0.004)/1.0001
                    current=0.02 if int(max(0,mcu))%2==0 else 0.005
                    writer.writerow((n,n/rate,current))
            fit=fit_current(path,pattern,rate)
            self.assertEqual(fit['status'],'PROVISIONAL')
            self.assertAlmostEqual(fit['offset_s'],0.004,delta=0.002)
            self.assertAlmostEqual(fit['drift_ppm'],100,delta=150)
            self.assertFalse(fit['electrically_validated'])
            self.assertFalse(fit['applied_to_campaigns'])
            rows=path.read_text().splitlines();del rows[10];path.write_text('\n'.join(rows)+'\n')
            with self.assertRaisesRegex(ValueError,'consecutive'):
                fit_current(path,pattern,rate)
