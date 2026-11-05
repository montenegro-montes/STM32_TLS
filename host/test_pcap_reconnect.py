"""Offline byte audit for two independent retry TCP streams."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from pcap_audit import audit_pcap_reconnect


class ReconnectPcapAuditTests(unittest.TestCase):
    def test_two_sessions_match_and_missing_byte_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events = []
            raw = {'tcp_tx': b'ABCD', 'tcp_rx': b'1234'}
            for index, port in enumerate((50001, 50002)):
                session = 'session-' + str(index)
                events.append(dict(event='tcp_connected', attempt_id='attempt',
                    session_id=session, local=['127.0.0.1', port],
                    remote=['127.0.0.1', 4443]))
                for stream in raw:
                    events.append(dict(event='bytes', attempt_id='attempt',
                        session_id=session, stream=stream, offset=2*index,
                        length=2))
            (root/'events.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in events))
            for stream, data in raw.items():
                (root/(stream+'.bin')).write_bytes(data)
            rows = ['0|50001|4443|1|4142', '0|4443|50001|1|3132',
                    '1|50002|4443|1|4344', '1|4443|50002|1|3334']
            with patch('pcap_audit.shutil.which', return_value='tshark'), patch(
                    'pcap_audit.subprocess.run', return_value=SimpleNamespace(
                        returncode=0, stdout='\n'.join(rows))):
                result = audit_pcap_reconnect(root/'capture.pcap', root, 'attempt')
                self.assertEqual(result['status'], 'matched')
                self.assertEqual(result['tcp_streams'], ['0', '1'])
            with patch('pcap_audit.shutil.which', return_value='tshark'), patch(
                    'pcap_audit.subprocess.run', return_value=SimpleNamespace(
                        returncode=0, stdout='\n'.join(rows[:-1]))):
                result = audit_pcap_reconnect(root/'capture.pcap', root, 'attempt')
                self.assertEqual(result['status'], 'mismatch')
                self.assertEqual(result['connections'][1]['directions'][
                    'server_to_client']['missing_pcap_bytes'], 2)

    def test_acknowledged_abort_accounts_for_contiguous_server_tail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            boot, first = '0102030405060708', '1112131415161718'
            second = '2122232425262728'
            events = [
                dict(sequence=1, event='tcp_connected', attempt_id='attempt',
                     session_id=first, local=['127.0.0.1', 50001],
                     remote=['127.0.0.1', 4443]),
                *[dict(sequence=2, event='bytes', attempt_id='attempt',
                       session_id=first, stream=stream, offset=0, length=2)
                  for stream in ('tcp_tx', 'tcp_rx')],
                dict(sequence=3, event='frame_rx', kind=21, session_id=first,
                     payload_hex=boot+first+'01'),
                dict(sequence=4, event='frame_tx', kind=22, session_id=first,
                     payload_hex=boot+first, complete=True),
                dict(sequence=5, event='tcp_connected', attempt_id='attempt',
                     session_id=second, local=['127.0.0.1', 50002],
                     remote=['127.0.0.1', 4443]),
                *[dict(sequence=6, event='bytes', attempt_id='attempt',
                       session_id=second, stream=stream, offset=2, length=2)
                  for stream in ('tcp_tx', 'tcp_rx')],
            ]
            (root/'events.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in events))
            (root/'tcp_tx.bin').write_bytes(b'ABCD')
            (root/'tcp_rx.bin').write_bytes(b'1234')
            rows = ['0|50001|4443|1|4142', '0|4443|50001|1|31325859',
                    '1|50002|4443|1|4344', '1|4443|50002|1|3334']
            with patch('pcap_audit.shutil.which', return_value='tshark'), patch(
                    'pcap_audit.subprocess.run', return_value=SimpleNamespace(
                        returncode=0, stdout='\n'.join(rows))):
                result = audit_pcap_reconnect(root/'capture.pcap', root, 'attempt')
                self.assertEqual(result['status'], 'matched_with_aborted_tail')
                self.assertEqual(result['aborted_unforwarded_server_bytes'], 2)
                a2_events=[dict(e,payload_hex=boot+first+'02') if e.get('kind')==21
                           else e for e in events]
                (root/'events.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in a2_events))
                self.assertEqual(audit_pcap_reconnect(
                    root/'capture.pcap',root,'attempt')['status'],'matched_with_aborted_tail')
                (root/'events.jsonl').write_text(''.join(json.dumps(e)+'\n' for e in
                    a2_events if e.get('kind') != 22))
                self.assertEqual(audit_pcap_reconnect(
                    root/'capture.pcap', root, 'attempt')['status'], 'mismatch')


if __name__ == '__main__':
    unittest.main()
