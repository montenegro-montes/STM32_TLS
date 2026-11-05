import csv
from pathlib import Path
import tempfile
import unittest
import statistics

from energy_offline import clip, merge, split_energy, subtract


class IntervalAuditTests(unittest.TestCase):
    def test_overlap_and_complement(self):
        parents = merge([(1, 3), (2, 4)])
        self.assertEqual(parents, [(1, 4)])
        self.assertEqual(subtract([(0, 5)], parents), [(0, 1), (4, 5)])
        self.assertEqual(clip([(0, 2), (4, 6)], (1, 5)), [(1, 2), (4, 5)])

    def test_linear_integration_and_reconstruction(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'current.csv'
            with path.open('w', newline='') as stream:
                writer = csv.writer(stream)
                writer.writerow(['record_id','time_s','current_a','voltage_reference_v'])
                for i, value in enumerate((0, 1, 2)):
                    writer.writerow([i, i, value, 2])
            result, count = split_energy(path, 1, 2, {
                'whole': [(0.5, 1.5)], 'left': [(0.5, 1.0)], 'right': [(1.0, 1.5)]}, 3)
            self.assertEqual(count, 3)
            self.assertAlmostEqual(result['whole'], 2.0)
            self.assertAlmostEqual(result['left'] + result['right'], result['whole'])

    def test_gap_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'current.csv'
            path.write_text('record_id,time_s,current_a,voltage_reference_v\n0,0,1,2\n2,2,1,2\n')
            with self.assertRaisesRegex(ValueError, 'gap'):
                split_energy(path, 1, 2, {'segment': [(0, 2)]}, 2)

    def check_real_audit(self, level):
        output = Path(__file__).resolve().parent.parent / 'artifacts/analysis/derived' / ('energy_offline_'+level.lower())
        if not (output/'observations.csv').exists():
            self.skipTest(level+' audit has not been run')
        with (output/'observations.csv').open() as stream:
            rows = [r for r in csv.DictReader(stream) if r['mapping']=='adjusted']
        self.assertEqual(len(rows), 360)
        for row in rows:
            parts = sum(float(v) for k,v in row.items()
                        if k.endswith('_energy_j') and not k.startswith('total_'))
            total = float(row['total_A_energy_j']) + float(row['total_B_energy_j'])
            self.assertLess(abs(parts-total), 1e-8)
        with (output/'calls_classified.csv').open() as stream:
            calls = list(csv.DictReader(stream))
        short = [r for r in calls if r['operation']=='tls_receive_callback'
                 and r['adjusted_status']=='UNAVAILABLE']
        self.assertGreater(len(short), 0)
        self.assertTrue(all(r['adjusted_energy_estimated_j']=='' for r in short))
        group = [r for r in rows if r['campaign_id']==rows[0]['campaign_id']]
        old = [float(r['total_B_energy_j'])-
               sum(float(r[p+'_energy_j']) for p in
                   ('certificate_processing_inclusive','certificate_verify_processing',
                    'server_finished_processing','client_finished_build_send','mlkem_decaps'))
               for r in group]
        new = [float(r['unattributed_B_energy_j']) for r in group]
        paired = statistics.stdev([a-b for a,b in zip(old,new)])
        self.assertGreater(paired, 0)
        with (output/'config_summary.csv').open() as stream:
            summary = next(r for r in csv.DictReader(stream) if r['campaign_id']==group[0]['campaign_id'])
        self.assertAlmostEqual(paired*1000,float(summary['recovered_B_sd_mj']),places=9)

    def test_real_audits_nulls_reconstruction_and_paired_sd(self):
        for level in ('L1','L3','L5'):
            with self.subTest(level=level):
                self.check_real_audit(level)


if __name__ == '__main__':
    unittest.main()
