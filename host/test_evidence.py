import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from evidence import Evidence, PacketCapture, EvidenceWriteError
from uart_frames import Decoder, encode, DATA
from pcap_audit import audit_pcap

class EvidenceTest(unittest.TestCase):
    def test_raw_roundtrip_fragmented_and_malformed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'capture'; log=Evidence(root)
            wire=b'noise'+encode(DATA,b'12345678\x7e\x7d\x00')+b'\x7eBAD\x7e'
            for offset in range(0,len(wire),3):
                log.data('uart_rx',wire[offset:offset+3],
                         {'monotonic_ns':100,'utc_ns':200},
                         {'monotonic_ns':105,'utc_ns':205},attempt_id=None)
            log.close(); log.close()
            raw=(root/'uart_rx.bin').read_bytes(); self.assertEqual(raw,wire)
            decoder=Decoder(); self.assertEqual(decoder.feed(raw),[(DATA,b'12345678\x7e\x7d\x00')]); self.assertEqual(decoder.errors,1)
            events=[json.loads(l) for l in (root/'events.jsonl').read_text().splitlines()]
            chunks=[r for r in events if r['event']=='bytes']
            self.assertEqual(b''.join(raw[r['offset']:r['offset']+r['length']] for r in chunks),wire)
            self.assertTrue(all(r['host_call_duration_ns']==5 for r in chunks))
            manifest=json.loads((root/'manifest.json').read_text())
            self.assertEqual(manifest['files']['uart_rx.bin']['size'],len(wire))
            with self.assertRaises(FileExistsError): Evidence(root)

    def test_disk_error_fatal(self):
        with tempfile.TemporaryDirectory() as tmp:
            log=Evidence(Path(tmp)/'capture'); log.index.close()
            # Actual OS write failure cannot become a serial reconnection loop.
            with patch.object(log,'index') as output:
                output.write.side_effect=OSError('disk full')
                with self.assertRaises(EvidenceWriteError): log.record('test')

    def test_missing_tcpdump_no_network_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture=PacketCapture(tmp,'a')
            with patch('evidence.shutil.which',return_value=None):
                with self.assertRaises(OSError): capture.start()
            self.assertFalse(capture.stop()['complete'])

    def test_missing_tshark_no_network_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture=PacketCapture(tmp,'a')
            with patch('evidence.shutil.which', side_effect=lambda name: (
                    '/usr/sbin/tcpdump' if name == 'tcpdump' else None)):
                with self.assertRaisesRegex(OSError, 'tshark is unavailable'):
                    capture.start()

    def test_attempt_capture_denied_does_not_start_server(self):
        from types import SimpleNamespace
        from scenario_menu import execute_attempt
        class Bridge:
            evidence_dir = None
            def pause_sessions(self): pass
            def stop(self): pass
            def attempt_events(self, attempt): return []
            def snapshot(self): return {'boot_id': None}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            with patch('scenario_menu.index_legacy_pcaps',return_value=(root,0)), \
                 patch('scenario_menu.PacketCapture.start',side_effect=OSError('BPF denied')), \
                 patch('scenario_menu.subprocess.Popen') as spawn:
                result, cancelled = execute_attempt(['never-execute'], 'owned', 'a', 1,
                    SimpleNamespace(attempt_timeout=1,verbose=False), root, Bridge(),root/'results')
                spawn.assert_not_called()
                self.assertTrue(cancelled)
                self.assertEqual(result['outcome'],'host_error')
                self.assertIsNone(result['client_verdict'])
                self.assertFalse(json.loads((root/'a-host.json').read_text())['pcap']['complete'])

    def test_pcap_drop_summary_and_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture=PacketCapture(tmp,'a')
            class Process:
                returncode=0
                def poll(self): return 0
            class Reader:
                def join(self,timeout): pass
                def is_alive(self): return False
            capture.process=Process(); capture.reader=Reader();capture.status['ready']=True
            capture.path.write_bytes(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,0))
            for drops,complete in [(0,True),(1,False)]:
                capture.log_path.write_text(f'0 packets captured\n{drops} packets dropped by kernel\n')
                result=capture.stop();self.assertEqual(result['complete'],complete)
                self.assertEqual(len(result['sha256']),64)
            capture.log_path.write_text('no final summary\n')
            self.assertFalse(capture.stop()['complete'])

    def test_pcap_byte_audit_detects_missing_tls_tail(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'events.jsonl').write_text(json.dumps({
                'event': 'tcp_connected', 'attempt_id': 'run-a',
                'local': ['127.0.0.1', 60000], 'remote': ['127.0.0.1', 4443]})+'\n')
            (root/'tcp_tx.bin').write_bytes(b'ABCD')
            (root/'tcp_rx.bin').write_bytes(b'xyz')
            extraction = ('1|60000|4443|1|41:42\n'
                          '1|4443|60000|1|78:79:7a\n')
            with patch('pcap_audit.shutil.which', return_value='/usr/bin/tshark'), \
                 patch('pcap_audit.subprocess.run', return_value=SimpleNamespace(
                     returncode=0, stdout=extraction)):
                result = audit_pcap(root/'capture.pcap', root, 'run-a')
            self.assertEqual(result['status'], 'mismatch')
            self.assertEqual(result['directions']['client_to_server']['missing_pcap_bytes'], 2)
            complete_extraction = ('1|60000|4443|1|41:42:43:44\n'
                                   '1|4443|60000|1|78:79:7a\n')
            with patch('pcap_audit.shutil.which', return_value='/usr/bin/tshark'), \
                 patch('pcap_audit.subprocess.run', return_value=SimpleNamespace(
                     returncode=0, stdout=complete_extraction)):
                self.assertEqual(audit_pcap(root/'capture.pcap', root, 'run-a')['status'],
                                 'matched')

if __name__=='__main__': unittest.main()
