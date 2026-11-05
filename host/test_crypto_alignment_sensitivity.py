import csv
from decimal import Decimal
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from crypto_alignment_sensitivity import analyze, overview_rows, scenarios, target_operations


class AlignmentSensitivityTests(unittest.TestCase):
    def make_capture(self, root):
        operation=root/'op-06';power=operation/'power';power.mkdir(parents=True)
        current=power/'current.csv'
        with current.open('w',newline='') as output:
            writer=csv.writer(output)
            writer.writerow(('record_id','time_s','current_a','voltage_reference_v'))
            for index in range(90):
                writer.writerow((index,index/1000,0.01+index/100000,3.3))
        digest=hashlib.sha256(current.read_bytes()).hexdigest()
        (power/'capture.json').write_text(json.dumps(dict(complete=True,
            trigger_mode='hardware',missing_samples=0,
            automatic_calibrations_during_capture=0,samples=90,
            sample_rate_hz=1000,voltage_reference_v=3.3,
            files={'current.csv':{'sha256':digest}})))
        lines=['READY,crypto-bench-v1','START','A,0,0,1000000,6']
        for batch in range(10):
            for phase,begin,end,calls in (('idle',1+8*batch,3+8*batch,0),
                                           ('active',4+8*batch,6+8*batch,10)):
                lines.append(f'W,6,sha256,512B,{batch},{phase},{calls},'
                             f'{begin},{begin*1000},{end},{end*1000},0')
        (operation/'uart.log').write_text('\n'.join(lines+['DONE'])+'\n')
        return operation,current

    def test_shift_changes_energy_without_upgrading_status(self):
        with TemporaryDirectory() as temp:
            operation,current=self.make_capture(Path(temp))
            result=analyze(operation,scenarios('0,1'),scenarios('0'))
            self.assertEqual(len(result['scenarios']),2)
            self.assertTrue(all(row['status']=='SENSITIVITY_ONLY' for row in result['scenarios']))
            self.assertNotEqual(result['scenarios'][0]['gross_mean_mj'],
                                result['scenarios'][1]['gross_mean_mj'])
            current.write_text(current.read_text()+'extra\n')
            with self.assertRaisesRegex(ValueError,'hash'):
                analyze(operation,scenarios('0'),scenarios('0'))

    def test_run_directory_requires_complete_combined_batches(self):
        with TemporaryDirectory() as temp:
            root=Path(temp)
            operation,_=self.make_capture(root)
            with self.assertRaisesRegex(ValueError,'no batches.csv'):
                target_operations(root)
            with (root/'batches.csv').open('w',newline='') as output:
                writer=csv.writer(output)
                writer.writerow(('phase',))
                writer.writerows(('active',) for _ in range(20))
            self.assertEqual(target_operations(root),[operation])
            result=analyze(operation,scenarios('0,1'),scenarios('0'))
            overview=overview_rows([result])[0]
            self.assertEqual(overview['operation_id'],6)
            self.assertEqual(overview['status'],'SENSITIVITY_ONLY')
            self.assertGreater(overview['gross_mean_mj_max_deviation_percent'],0)

    def test_invalid_grid_rejected(self):
        for grid in ('', '0,0', 'nan', 'x'):
            with self.subTest(grid=grid), self.assertRaises(ValueError):
                scenarios(grid)


if __name__=='__main__':
    unittest.main()
