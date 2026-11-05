import unittest
import csv
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

from summarize_crypto_microbench import summarize
from run_crypto_microbench import CSV_FIELDS, operation_count_from_elf, ready_operation_count, probe_ready, resolve_ports, resolve_probe_uart, resume_run, run_one, validate_elf


class IsolatedCryptoSummaryTests(unittest.TestCase):
    def batches(self, idle=True):
        out = {}
        for number in range(10):
            identity = ('run-1', 'firmware-hash', 'mlkem_keygen', 'ML-KEM-768', str(number))
            out[identity+('active',)] = dict(calls=10, energy_j=.020+number*.0001,
                                             duration_s=.1)
            if idle:
                out[identity+('idle',)] = dict(calls=0, energy_j=.005,
                                               duration_s=.1)
        return out

    def test_weighted_gross_and_paired_idle_adjustment(self):
        summary, batches = summarize(self.batches())
        row = summary[0]
        self.assertEqual(row['successful_calls'], 100)
        self.assertEqual(row['batches'], 10)
        self.assertAlmostEqual(row['gross_mean_mj'], 2.045)
        self.assertAlmostEqual(row['idle_adjusted_mean_mj'], 1.545)
        self.assertEqual(len(batches), 10)
        self.assertGreater(row['gross_batch_sd_mj'], 0)

    def test_missing_idle_is_null_not_zero(self):
        summary, _ = summarize(self.batches(idle=False))
        self.assertIsNone(summary[0]['idle_adjusted_mean_mj'])
        self.assertEqual(summary[0]['idle_control'], 'unavailable')

    def test_autodetect_ports_and_default_elf(self):
        ports = [SimpleNamespace(device=name, vid=0x0483, pid=pid,
                                 description=label, product=label)
                 for name, pid, label in (('/dev/cu.board', 0x374e, 'STM32 STLink'),
                                          ('/dev/cu.meter-uart', 0x3757, 'STLINK-V3PWR'),
                                          ('/dev/cu.meter-pwr', 0x3757, 'STLINK-V3PWR'))]
        metadata = {'/dev/cu.meter-uart': {'interface': 1, 'serial': 's', 'location': 'l'},
                    '/dev/cu.meter-pwr': {'interface': 4, 'serial': 's', 'location': 'l'}}
        self.assertEqual(resolve_ports(None, None, ports, metadata),
                         ('/dev/cu.board', '/dev/cu.meter-pwr'))
        self.assertEqual(resolve_probe_uart(None, ports, metadata), '/dev/cu.board')
        self.assertEqual(resolve_probe_uart('/dev/cu.board', ports, {}), '/dev/cu.board')
        with self.assertRaisesRegex(ValueError, 'disconnected'):
            resolve_ports('/dev/cu.missing', None, ports, metadata)
        with TemporaryDirectory() as temp:
            build = Path(temp) / 'firmware-build'
            elf = build / 'Release' / 'wolfSSL_TLS13.elf'
            elf.parent.mkdir(parents=True)
            elf.write_bytes(b'\x7fELFtest')
            digest = hashlib.sha256(elf.read_bytes()).hexdigest()
            (build / 'build.json').write_text(json.dumps(dict(lab_mode=15,
                returncode=0, elf_sha256=digest)))
            self.assertEqual(validate_elf(elf), digest)

    def test_legacy_and_shake_operation_counts(self):
        with TemporaryDirectory() as temp:
            elf=Path(temp)/'benchmark.elf'
            elf.write_bytes(b'\x7fELFold')
            self.assertEqual(operation_count_from_elf(elf),23)
            elf.write_bytes(b'\x7fELFnew:512B-to-32B')
            self.assertEqual(operation_count_from_elf(elf),26)
        self.assertEqual(ready_operation_count('READY,crypto-bench-v1'),23)
        self.assertEqual(ready_operation_count('READY,crypto-bench-v1,26'),26)
        with self.assertRaisesRegex(ValueError,'READY operation count'):
            ready_operation_count('READY,crypto-bench-v1,99')

    def test_board_count_mismatch_stops_before_capture(self):
        class ReadySerial:
            def reset_input_buffer(self): pass
        fake_capture=Mock(start_requested=False)
        with TemporaryDirectory() as temp, patch(
                'run_crypto_microbench.STLinkCapture',return_value=fake_capture), patch(
                'run_crypto_microbench.probe_ready',return_value='READY,crypto-bench-v1'):
            args=SimpleNamespace(meter_port='/dev/cu.meter',rate=20000,settle_seconds=0,
                                 allow_power_on=False,timeout=1,run_id='test',operation_count=26)
            with self.assertRaisesRegex(ValueError,'does not match'):
                run_one(ReadySerial(),args,0,Path(temp),'hash')
            fake_capture.start.assert_not_called()
            self.assertTrue((Path(temp)/'op-00/failure.json').is_file())

    def test_probe_reports_missing_firmware_and_saves_uart_failure(self):
        class SilentSerial:
            def __init__(self): self.writes=[]
            def reset_input_buffer(self): pass
            def write(self,data): self.writes.append(data)
            def readline(self): return b''
        port=SilentSerial()
        with self.assertRaisesRegex(TimeoutError, 'does not flash'):
            probe_ready(port,[],attempts=2,timeout_per_attempt=0)
        self.assertEqual(port.writes,[b'PING\n',b'PING\n'])
        order=[]
        fake_capture=Mock(start_requested=False)
        fake_capture.prepare.side_effect=lambda **kwargs: order.append('prepare')
        def missing_ready(*args, **kwargs):
            order.append('probe')
            raise TimeoutError('No READY')
        with TemporaryDirectory() as temp, patch(
                'run_crypto_microbench.STLinkCapture',return_value=fake_capture), patch(
                'run_crypto_microbench.probe_ready',side_effect=missing_ready):
            args=SimpleNamespace(meter_port='/dev/cu.meter',rate=20000,settle_seconds=0,
                                 allow_power_on=False,timeout=1,run_id='test')
            with self.assertRaisesRegex(TimeoutError,'No READY'):
                run_one(port,args,6,Path(temp),'hash')
            operation=Path(temp)/'op-06'
            self.assertEqual(order,['prepare','probe'])
            fake_capture.start.assert_not_called()
            fake_capture.stop.assert_called_once()
            self.assertTrue((operation/'uart.log').is_file())
            self.assertIn('No READY',(operation/'failure.json').read_text())

    def test_resume_preserves_completed_and_archives_closed_partial(self):
        with TemporaryDirectory() as temp:
            root=Path(temp)
            (root/'run.json').write_text(json.dumps(dict(run_id='run',
                elf_sha256='hash',mode=15)))
            with (root/'batches.csv').open('w',newline='') as output:
                writer=csv.DictWriter(output,fieldnames=CSV_FIELDS)
                writer.writeheader()
                for op_id in (0,1):
                    operation=root/f'op-{op_id:02d}'
                    (operation/'power').mkdir(parents=True)
                    (operation/'power/capture.json').write_text(json.dumps({'complete':True}))
                    (operation/'batch_windows.json').write_text('{}')
                    for batch in range(10):
                        for phase in ('idle','active'):
                            writer.writerow(dict(run_id='run',firmware_sha256='hash',
                                primitive=f'primitive-{op_id}',variant='v',batch_id=batch,
                                phase=phase,calls=0 if phase=='idle' else 10,
                                energy_j=0.1,duration_s=0.1,status='PROVISIONAL'))
            partial=root/'op-02'
            (partial/'power').mkdir(parents=True)
            (partial/'power/capture.json').write_text(json.dumps({'complete':False}))
            completed,rows=resume_run(root,'run','hash')
            self.assertEqual(completed,2)
            self.assertEqual(len(rows),40)
            self.assertFalse(partial.exists())
            self.assertEqual(len(list((root/'interrupted').glob('op-02-*'))),1)

    def test_incomplete_or_mixed_baseline_rejected(self):
        partial = self.batches()
        partial.pop(('run-1','firmware-hash','mlkem_keygen','ML-KEM-768','0','idle'))
        with self.assertRaisesRegex(ValueError, 'missing paired idle'):
            summarize(partial)
        with self.assertRaisesRegex(ValueError, 'only 90 calls'):
            summarize({k:v for k,v in self.batches().items() if k[4]!='0'}, min_batches=2)


if __name__ == '__main__':
    unittest.main()
