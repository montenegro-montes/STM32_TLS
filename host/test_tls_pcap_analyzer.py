"""Behavioral checks for PCAP/keylog association and verdict boundaries."""
from pathlib import Path
import json
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from tls_pcap_analyzer import (analyze_rows, handshake_timing, keylog_randoms,
                               packet_statistics, resolve_record, target_trace_intervals)


def row(number, direction, types='', random='', group='', sni='', cipher='', cert='', alert='', app=''):
    client = direction == 'client'
    return {'frame.number': str(number), 'frame.time_epoch': f'1000.{number:06d}',
            'frame.len': '60', 'ip.len': '56', 'tcp.seq': str(number), 'tcp.len': '0',
            'tcp.flags.syn': '0', 'tcp.flags.ack': '1',
            'tcp.stream': '3',
            'tcp.srcport': '50000' if client else '4443',
            'tcp.dstport': '4443' if client else '50000',
            'tls.handshake.type': types, 'tls.handshake.length': '',
            'tls.handshake.random': random,
            'tls.handshake.extensions_key_share_group': group,
            'tls.handshake.extensions_server_name': sni,
            'tls.handshake.ciphersuite': cipher,
            'tls.handshake.certificate': cert, 'tls.handshake.sig_hash_alg': '',
            'tls.alert_message.desc': alert, 'data.data': app}


class AnalyzerTest(unittest.TestCase):
    def test_resolve_all_menu_record_locations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for directory, attempt in (('x509-network/run-new', 'new-a0001'),
                                       ('menu/session-old', 'old-a0001'),
                                       ('mtc-network/run-mtc', 'mtc-a0001'),
                                       ('measurement/measure-new', 'measure-a0001')):
                target = root / 'artifacts' / directory
                target.mkdir(parents=True)
                (target / (attempt + '-host.json')).write_text(
                    json.dumps({'attempt_id': attempt}))
            with patch('tls_pcap_analyzer.ROOT', root):
                for attempt in ('new-a0001', 'old-a0001', 'mtc-a0001', 'measure-a0001'):
                    self.assertEqual(resolve_record(attempt + '.pcap', None)['attempt_id'],
                                     attempt)

    def test_measurement_record_collision_requires_explicit_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for directory in ('measurement/run-new', 'menu/session-old'):
                target = root / 'artifacts' / directory
                target.mkdir(parents=True)
                (target / 'same-a0001-host.json').write_text(
                    json.dumps({'attempt_id': 'same-a0001'}))
            with patch('tls_pcap_analyzer.ROOT', root):
                with self.assertRaisesRegex(ValueError, 'More than one host record'):
                    resolve_record('same-a0001.pcap', None)

    def setUp(self):
        self.random = 'ab' * 32
        self.der = b'fixture-certificate'
        import hashlib
        self.manifest = {'cases': {'valid': {'certificate_sha256': hashlib.sha256(self.der).hexdigest()}}}
        self.rows = [row(1, 'client', '1', self.random, '23', 'stm32-lab.local'),
                     row(2, 'server', '2,8,11,15,20', 'cd' * 32, '23', '', '0x1301', self.der.hex()),
                     row(3, 'client', '20'),
                     row(4, 'client', app=b'STM32 TLS13 PING\n'.hex()),
                     row(5, 'server', app=b'MAC TLS13 PONG\n'.hex()),
                     row(6, 'server', alert='0'), row(7, 'client', alert='0')]

    def test_matching_keylog_ignores_probe_stream_and_close_notify(self):
        probe = row(0, 'client', '1', 'ef' * 32)
        probe['tcp.stream'] = '0'
        result = analyze_rows([probe] + self.rows, {self.random}, 'x509', 'P-256',
                              'valid', self.manifest, None)
        self.assertEqual(result['tcp_stream'], '3')
        self.assertTrue(all(c['status'] == 'PASS' for c in result['checks']))
        self.assertEqual(len(result['alerts']), 2)

    def test_wrong_keylog_fails_closed(self):
        with self.assertRaisesRegex(ValueError, 'ClientHello random'):
            analyze_rows(self.rows, {'ff' * 32}, 'x509', 'P-256',
                         'valid', self.manifest, None)

    def test_1000_byte_application_split_across_records(self):
        from application_payload import REQUEST, RESPONSE
        rows = self.rows[:3] + [
            row(4, 'client', app=REQUEST[:317].hex()),
            row(5, 'client', app=REQUEST[317:].hex()),
            row(6, 'server', app=RESPONSE[:512].hex()),
            row(7, 'server', app=RESPONSE[512:].hex()),
        ] + self.rows[-2:]
        result = analyze_rows(rows, {self.random}, 'x509', 'P-256',
                              'valid', self.manifest, None)
        check = next(c for c in result['checks'] if c['name'] == 'Application request/response')
        self.assertEqual(check['status'], 'PASS')
        rows[6] = row(7, 'server', app=RESPONSE[512:-1].hex())
        result = analyze_rows(rows, {self.random}, 'x509', 'P-256',
                              'valid', self.manifest, None)
        check = next(c for c in result['checks'] if c['name'] == 'Application request/response')
        self.assertEqual(check['status'], 'FAIL')

    def test_requested_signature_must_match_certificate_verify(self):
        record=dict(command=['--signature','ML-DSA-44'])
        for observed,expected in [('0x0904','PASS'),('0x0403','FAIL'),('','FAIL')]:
            self.rows[1]['tls.handshake.sig_hash_alg']=observed
            result=analyze_rows(self.rows,{self.random},'x509','P-256','valid',self.manifest,record)
            check=next(c for c in result['checks'] if c['name']=='Requested authentication signature scheme')
            self.assertEqual(check['status'],expected)

    def test_missing_finished_and_wrong_certificate_fail(self):
        rows = [r for r in self.rows if r['frame.number'] != '3']
        rows[1] = dict(rows[1], **{'tls.handshake.certificate': b'wrong'.hex()})
        result = analyze_rows(rows, {self.random}, 'x509', 'P-256',
                              'valid', self.manifest, None)
        failures = {c['name'] for c in result['checks'] if c['status'] == 'FAIL'}
        self.assertIn('Client Finished', failures)
        self.assertIn('Pinned server certificate DER', failures)

    def test_keylog_parser_rejects_invalid_hex(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / 'bad.keylog'
            file.write_text('CLIENT_TRAFFIC_SECRET_0 invalid deadbeef\n')
            with self.assertRaisesRegex(ValueError, 'Malformed'):
                keylog_randoms(file)

    def test_packet_counts_deduplicate_retransmitted_payload(self):
        first = dict(self.rows[0], **{'tcp.seq': '1', 'tcp.len': '100'})
        retransmission = dict(first, **{'frame.number': '8'})
        reply = dict(self.rows[1], **{'tcp.seq': '1', 'tcp.len': '40'})
        result = packet_statistics([dict(first, direction='client'),
                                    dict(retransmission, direction='client'),
                                    dict(reply, direction='server')])
        self.assertEqual(result['client']['packets'], 2)
        self.assertEqual(result['client']['tcp_payload_bytes_unique'], 100)
        self.assertEqual(result['client']['tcp_retransmitted_or_overlapping_bytes'], 100)
        self.assertEqual(result['total']['tcp_payload_bytes_unique'], 140)

    def test_packet_timing_marks_coalesced_server_flight(self):
        result = analyze_rows(self.rows, {self.random}, 'x509', 'P-256',
                              'valid', self.manifest, None)
        self.assertEqual(result['timing']['intervals_ns']['total_handshake'], 2000)
        self.assertEqual(result['timing']['intervals_ns']['server_hello_to_certificate'], 0)
        self.assertIn('server_hello_to_certificate', result['timing']['same_packet_intervals'])

    def test_tcp_setup_is_separate_from_tls_handshake(self):
        syn = dict(row(0, 'client'), **{'tcp.flags.syn': '1', 'tcp.flags.ack': '0'})
        syn_ack = dict(row(1, 'server'), **{'tcp.flags.syn': '1', 'tcp.flags.ack': '1'})
        ack = row(2, 'client')
        hello = dict(self.rows[0], **{'frame.number': '3',
                                     'frame.time_epoch': '1000.000003'})
        finished = dict(self.rows[2], **{'frame.number': '5',
                                        'frame.time_epoch': '1000.000005'})
        rows = [dict(item, direction=('client' if item['tcp.srcport'] == '50000' else 'server'))
                for item in (syn, syn_ack, ack, hello, finished)]
        timing = handshake_timing(rows)['intervals_ns']
        self.assertEqual(timing['tcp_setup'], 2000)
        self.assertEqual(timing['total_handshake'], 2000)
        self.assertEqual(timing['tcp_syn_to_client_finished'], 5000)

    def test_retry_target_connect_spans_both_attempts(self):
        record = {'target_trace_complete': True,
                  'client_verdict': {'mode': 17, 'cycle_counter_enabled': True,
                                     'overflow': False, 'core_clock_hz': 1_000_000,
                                     'points': [dict(event=name, target_tick_ms=ms,
                                                     target_cycle32=ms * 1000)
                                        for name, ms in (('time_ready', 1),
                                            ('authority_begin', 1), ('authority_end', 3),
                                            ('connect_begin', 3), ('time_ready', 4),
                                            ('authority_begin', 4), ('authority_end', 6),
                                            ('connect_begin', 6), ('connect_end', 9))]}}
        intervals = target_trace_intervals(record)['intervals']
        self.assertEqual(intervals['tls_connect_inclusive']['target_tick_ms'], 6)
        self.assertEqual(intervals['authority_load']['target_tick_ms'], 2)
        self.assertEqual(intervals['authority_load_retry']['target_tick_ms'], 2)

    def test_target_nested_phase_is_not_added_to_connect(self):
        record = {'target_trace_complete': True,
                  'client_verdict': {'cycle_counter_enabled': True, 'overflow': False,
                                     'core_clock_hz': 80_000_000,
                                     'points': [
                                         {'event': 'connect_begin', 'target_tick_ms': 10, 'target_cycle32': 800_000},
                                         {'event': 'cert_begin', 'target_tick_ms': 11, 'target_cycle32': 880_000},
                                         {'event': 'cert_end', 'target_tick_ms': 13, 'target_cycle32': 1_040_000},
                                         {'event': 'connect_end', 'target_tick_ms': 14, 'target_cycle32': 1_120_000}]}}
        intervals = target_trace_intervals(record)['intervals']
        self.assertEqual(intervals['tls_connect_inclusive']['target_cycle_elapsed_ns'], 4_000_000)
        self.assertEqual(intervals['certificate_processing_inclusive']['target_cycle_elapsed_ns'], 2_000_000)


if __name__ == '__main__':
    unittest.main()
