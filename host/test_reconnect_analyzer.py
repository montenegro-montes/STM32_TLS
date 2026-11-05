"""Offline two-stream PCAP interpretation; no TLS connection is opened."""
import hashlib
import unittest

from application_payload import REQUEST, RESPONSE
from campaign_analysis import metric_values
from test_tls_pcap_analyzer import row
from tls_pcap_analyzer import analyze_rows


class ReconnectAnalyzerTests(unittest.TestCase):
    def rows(self):
        first = row(1, 'client', '1', 'aa'*32, '4588', 'server.mtc.example.com')
        first.update({'tcp.stream': '1', 'tcp.srcport': '50001', 'tcp.dstport': '4443'})
        first_server = row(2, 'server', '2,8', group='4588', cipher='0x1301')
        first_server.update({'tcp.stream': '1', 'tcp.srcport': '4443', 'tcp.dstport': '50001'})
        second = [row(4, 'client', '1', 'bb'*32, '4588', 'server.mtc.example.com'),
                  row(5, 'server', '2,8,11,15,20', group='4588', cipher='0x1301',
                      cert=b'fixture-cert'.hex()),
                  row(6, 'client', '20'),
                  row(7, 'client', app=REQUEST.hex()),
                  row(8, 'server', app=RESPONSE.hex()),
                  row(9, 'server', alert='0'), row(10, 'client', alert='0')]
        for item in second:
            item['tcp.stream'] = '2'
            if item['tcp.srcport'] == '50000':
                item['tcp.srcport'] = '50002'
            else:
                item['tcp.dstport'] = '50002'
        return [first, first_server] + second

    def manifest(self):
        return {'expected_dns': 'server.mtc.example.com',
                'server_serial': 123,
                'server_certificate_sha256_der': hashlib.sha256(b'fixture-cert').hexdigest()}

    def test_reconnect_counts_both_sessions_and_separates_metrics(self):
        record = {'attempt_id': 'retry', 'command': [],
                  'confirmed_boot_id': 'boot-1', 'retry_boot_id': 'boot-2',
                  'target_trace_complete': True,
                  'bridge_events': [{'event': 'retry_intent',
                                     'reason': 'trust_anchor_selection_mismatch',
                                     'boot_id': 'boot-1',
                                     'session_id': 'session-1'},
                                    {'event': 'retry_ack_sent', 'boot_id': 'boot-1',
                                     'session_id': 'session-1'},
                                    {'event': 'retry_rearmed',
                      'previous_boot_id': 'boot-1', 'next_boot_id': 'boot-2'}],
                  'pcap': {'path': '/tmp/retry.pcap', 'complete': True,
                           'byte_audit': {'status': 'matched', 'tcp_streams': ['1', '2']}},
                  'client_verdict': {'boot_id': 'boot-2', 'passed': True, 'result': 0, 'mode': 17,
                                     'group': 3, 'scenario': 255, 'check_mask': 1023,
                                     'mtc_serial': 123, 'mtc_signer_mask': 3}}
        result = analyze_rows(self.rows(), {'bb'*32}, 'mtc-reconnect',
                              'X25519MLKEM768', 'valid', self.manifest(), record)
        self.assertTrue(all(item['status'] == 'PASS' for item in result['checks']))
        self.assertEqual(result['packets']['total']['packets'], 9)
        self.assertEqual(result['reconnect']['first_tcp_stream'], '1')
        self.assertEqual(result['reconnect']['successful_tcp_stream'], '2')
        metrics = metric_values(result, None)
        self.assertEqual(metrics['pcap_first_attempt_total_packets'], 2)
        self.assertEqual(metrics['pcap_successful_attempt_total_packets'], 7)
        self.assertEqual(metrics['pcap_total_packets'], 9)
        self.assertEqual(metrics['pcap_reconnect_client_hello_to_finished_ns'], 5000)
        self.assertNotIn('pcap_total_handshake_ns', metrics)
        record['bridge_events'] = []
        failed = analyze_rows(self.rows(), {'bb'*32}, 'mtc-reconnect',
                              'X25519MLKEM768', 'valid', self.manifest(), record)
        self.assertIn('FAIL', [item['status'] for item in failed['checks']])

    def test_missing_first_stream_or_wrong_capture_audit_fails_closed(self):
        with self.assertRaisesRegex(ValueError, 'two distinct ordered'):
            analyze_rows(self.rows()[2:], {'bb'*32}, 'mtc-reconnect',
                         'X25519MLKEM768', 'valid', self.manifest(), None)
        rows = self.rows()
        rows[1]['tls.handshake.type'] = '2'
        result = analyze_rows(rows, {'bb'*32}, 'mtc-reconnect',
                              'X25519MLKEM768', 'valid', self.manifest(), None)
        self.assertIn('FAIL', [item['status'] for item in result['checks']])

    def test_first_connection_must_use_the_same_hybrid_key_share(self):
        rows = self.rows()
        rows[1]['tls.handshake.extensions_key_share_group'] = '23'
        result = analyze_rows(rows, {'bb'*32}, 'mtc-reconnect',
                              'X25519MLKEM768', 'valid', self.manifest(), None)
        check = next(item for item in result['checks']
                     if item['name'] == 'First negotiated key share and TLS 1.3 cipher')
        self.assertEqual(check['status'], 'FAIL')

    def test_a2_first_certificate_must_match_the_pinned_other_subtree(self):
        rows=self.rows()
        rows[1]['tls.handshake.type']='2,8,11'
        rows[1]['tls.handshake.certificate']=b'a2-landmark'.hex()
        manifest=self.manifest()
        manifest['a2_landmark_certificate_sha256']=hashlib.sha256(b'a2-landmark').hexdigest()
        result=analyze_rows(rows,{'bb'*32},'mtc-coverage-reconnect',
                            'X25519MLKEM768','valid',manifest,None)
        check=next(item for item in result['checks']
                   if item['name']=='First Landmark certificate is the pinned out-of-subtree A2 leaf')
        self.assertEqual(check['status'],'PASS')
        rows[1]['tls.handshake.certificate']=b'other'.hex()
        result=analyze_rows(rows,{'bb'*32},'mtc-coverage-reconnect',
                            'X25519MLKEM768','valid',manifest,None)
        check=next(item for item in result['checks']
                   if item['name']=='First Landmark certificate is the pinned out-of-subtree A2 leaf')
        self.assertEqual(check['status'],'FAIL')


if __name__ == '__main__':
    unittest.main()
