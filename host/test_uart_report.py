import unittest

from uart_frames import Decoder, REPORT, encode, parse_report, trace_complete


class ReportProtocolTests(unittest.TestCase):

    def test_local_a1_result_is_bound_to_version_two_report(self):
        for mode, expected in ((19, -15206), (20, -15204)):
            payload = bytearray(48)
            payload[16] = 2
            payload[17] = mode
            payload[29] = 3
            payload[44:48] = expected.to_bytes(4, 'big', signed=True)
            self.assertEqual(parse_report(bytes(payload))['local_landmark_result'], expected)
            payload[44:48] = (0).to_bytes(4, 'big', signed=True)
            with self.assertRaisesRegex(ValueError, 'Landmark rejection reason'):
                parse_report(bytes(payload))

    def test_local_a1_trace_requires_import_then_standalone(self):
        names = ['time_ready', 'authority_begin', 'authority_end',
                 'landmark_import_begin', 'landmark_import_end', 'connect_begin',
                 'cert_begin', 'mtc_parse_begin', 'mtc_parse_end',
                 'merkle_begin', 'merkle_end', 'cosign_begin', 'cosign_end',
                 'peer_key_begin', 'peer_key_end', 'cert_end', 'connect_end',
                 'checks_end', 'application_end', 'run_end']
        for mode, expected in ((19, -15206), (20, -15204)):
            report = dict(mode=mode, passed=True, overflow=False, mtc_signer_mask=3,
                          local_landmark_result=expected,
                          points=[dict(event=name) for name in names])
            self.assertTrue(trace_complete(report))
            report['local_landmark_result'] = 0
            self.assertFalse(trace_complete(report))

    def test_x25519_group_reports_and_unknown_group_rejection(self):
        for mode in (3, 9, 13):
            payload = bytearray(44)
            payload[16] = 1
            payload[17] = mode
            payload[29] = 3
            self.assertEqual(parse_report(bytes(payload))['group'], 3)
            payload[29] = 4
            with self.assertRaisesRegex(ValueError, 'Invalid client group'):
                parse_report(bytes(payload))


    def test_optional_gpio_event_preserves_report_header_format(self):
        header = (bytes(16) + bytes((1, 2, 1, 1)) + bytes(4) + bytes((1,)) +
                  (120000000).to_bytes(4, 'big') + bytes((1, 0)) + bytes(4) + bytes(8) + bytes((0,)))
        parsed = parse_report(header + bytes((25,)) + bytes(8))
        self.assertEqual(parsed['version'], 1)
        self.assertEqual(parsed['points'][0]['event'], 'energy_sync')

    def test_framed_report_and_signed_failure(self):
        payload = (bytes.fromhex('0102030405060708') +
                   bytes.fromhex('1112131415161718') +
                   bytes((1, 13, 0, 1)) +
                   (-14900).to_bytes(4, 'big', signed=True) +
                   bytes((2,)) + (120000000).to_bytes(4, 'big') + bytes((2, 255)) +
                   (7).to_bytes(4, 'big') + (1234).to_bytes(8, 'big') + bytes((3,)) +
                   bytes((2,)) + (100).to_bytes(4, 'big') +
                   (200).to_bytes(4, 'big') +
                   bytes((3,)) + (105).to_bytes(4, 'big') +
                   (900).to_bytes(4, 'big'))
        self.assertEqual(Decoder().feed(encode(REPORT, payload)), [(REPORT, payload)])
        parsed = parse_report(payload)
        self.assertEqual(parsed['mode'], 13)
        self.assertEqual(parsed['group'], 2)
        self.assertEqual(parsed['result'], -14900)
        self.assertEqual(parsed['core_clock_hz'], 120000000)
        self.assertTrue(parsed['checks']['native_certificate_verify'])
        self.assertEqual(parsed['mtc_serial'], 1234)
        self.assertEqual([point['event'] for point in parsed['points']],
                         ['connect_begin', 'connect_end'])

    def test_rejects_truncated_and_unknown_events(self):
        header = (bytes(16) + bytes((1, 9, 1, 0)) + bytes(4) + bytes((1,)) +
                  bytes(4) + bytes((1, 255)) + bytes(4) + bytes(8) + bytes((3,)))
        with self.assertRaises(ValueError):
            parse_report(header)
        with self.assertRaises(ValueError):
            parse_report(header + bytes((255,)) + bytes(8))

    def test_mtc_pass_requires_all_client_checks(self):
        payload = (bytes(16) + bytes((1, 9, 1, 1)) + bytes(4) +
                   bytes((0,)) + (120000000).to_bytes(4, 'big') +
                   bytes((1, 255)) + bytes(4) + bytes(8) + bytes((0,)))
        with self.assertRaisesRegex(ValueError, 'lacks required'):
            parse_report(payload)

    def test_landmark_unavailable_report_requires_mtc_checks(self):
        payload = (bytes(16) + bytes((1, 16, 1, 1)) + bytes(4) +
                   bytes((0,)) + (120000000).to_bytes(4, 'big') +
                   bytes((3, 255)) + bytes(4) + bytes(8) + bytes((0,)))
        with self.assertRaisesRegex(ValueError, 'lacks required'):
            parse_report(payload)

    def test_a2_trace_separates_rejected_certificate_from_successful_retry(self):
        names=['time_ready','authority_begin','authority_end',
               'landmark_import_begin','landmark_import_end','connect_begin',
               'cert_begin','mtc_parse_begin','mtc_parse_end',
               'landmark_proof_begin','landmark_proof_end',
               'local_free_begin','local_free_end',
               'time_ready','authority_begin','authority_end','connect_begin',
               'cert_begin','mtc_parse_begin','mtc_parse_end',
               'merkle_begin','merkle_end','cosign_begin','cosign_end',
               'peer_key_begin','peer_key_end','cert_end','connect_end',
               'checks_end','application_end','local_free_begin','local_free_end','run_end']
        report=dict(mode=18,passed=True,overflow=False,mtc_signer_mask=3,
                    points=[dict(event=name) for name in names])
        self.assertTrue(trace_complete(report))
        report['points']=[point for point in report['points']
                          if point['event']!='landmark_proof_end']
        self.assertFalse(trace_complete(report))

    def test_complete_trace_needs_certificate_and_all_endpoints(self):
        events = ['time_ready', 'ca_load_begin', 'ca_load_end', 'connect_begin',
                  'cert_begin', 'cert_end', 'connect_end', 'checks_end',
                  'application_end', 'run_end']
        report = {'mode': 3, 'passed': True, 'overflow': False,
                  'points': [{'event': name} for name in events]}
        self.assertTrue(trace_complete(report))
        report['points'] = [{'event': name} for name in events if name != 'cert_end']
        self.assertFalse(trace_complete(report))

    def test_landmark_trace_requires_provision_before_tls(self):
        events = ['time_ready', 'authority_begin', 'authority_end',
                  'landmark_import_begin', 'landmark_import_end', 'connect_begin',
                  'cert_begin', 'mtc_parse_begin', 'mtc_parse_end',
                  'landmark_proof_begin', 'landmark_proof_end',
                  'peer_key_begin', 'peer_key_end', 'cert_end',
                  'connect_end', 'checks_end', 'application_end', 'run_end']
        report = {'mode': 13, 'passed': True, 'overflow': False,
                  'points': [{'event': name} for name in events]}
        self.assertTrue(trace_complete(report))
        report['points'][3], report['points'][4] = report['points'][4], report['points'][3]
        self.assertFalse(trace_complete(report))


if __name__ == '__main__':
    unittest.main()
