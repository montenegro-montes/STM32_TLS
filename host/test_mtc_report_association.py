import unittest

from mtc_network_run import network_scenario
from scenario_menu import associate_client_report
from uart_frames import trace_complete


def report(mode, group, case=255, boot_id='boot-1'):
    prefix = ['time_ready', 'authority_begin', 'authority_end']
    if mode in (13, 19, 20):
        prefix += ['landmark_import_begin', 'landmark_import_end']
    middle = ['connect_begin', 'cert_begin', 'mtc_parse_begin',
              'mtc_parse_end']
    if mode in (9, 16, 19, 20):
        middle += ['merkle_begin', 'merkle_end', 'cosign_begin', 'cosign_end']
    else:
        middle += ['landmark_proof_begin', 'landmark_proof_end']
    events = prefix + middle + ['peer_key_begin', 'peer_key_end', 'cert_end',
                                'connect_end', 'checks_end', 'application_end',
                                'run_end']
    return {'boot_id': boot_id, 'mode': mode, 'group': group,
            'scenario': case, 'result': 0, 'passed': True,
            'overflow': False, 'check_mask': 1023,
            'mtc_signer_mask': 0 if mode == 13 else 3,
            'local_landmark_result': -15206 if mode == 19 else -15204 if mode == 20 else None,
            'points': [{'event': event} for event in events]}


def record(*reports):
    return {'confirmed_boot_id': 'boot-1', 'client_verdict': None,
            'bridge_events': [{'event': 'client_report', 'report': item}
                              for item in reports]}


class MTCReportAssociationTests(unittest.TestCase):
    def test_local_a1_modes_require_matching_rejection_and_standalone_trace(self):
        for case, mode in (('mtc-landmark-expired', 19),
                           ('mtc-landmark-corrupted', 20)):
            scenario = (None, case, 'X25519MLKEM768', 'valid', None, None)
            uart = report(mode, 3)
            attempt = record(uart)
            associate_client_report(attempt, scenario)
            self.assertIs(attempt['client_verdict'], uart)
            self.assertTrue(attempt['target_trace_complete'])
            uart['local_landmark_result'] = 0
            self.assertFalse(trace_complete(uart))

    def test_landmark_unavailable_requires_distinct_mode_and_standalone_trace(self):
        scenario = network_scenario('landmark-unavailable', 'X25519MLKEM768')
        uart = report(16, 3)
        attempt = record(uart)
        associate_client_report(attempt, scenario)
        self.assertIs(attempt['client_verdict'], uart)
        self.assertTrue(attempt['target_trace_complete'])
        invalid = record(report(16, 3))
        invalid['bridge_events'][0]['report']['mtc_signer_mask'] = 0
        associate_client_report(invalid, scenario)
        self.assertFalse(invalid['target_trace_complete'])
        wrong = record(report(9, 3))
        associate_client_report(wrong, scenario)
        self.assertIn('mode: expected 16', wrong['client_report_error'])

    def test_four_network_profiles_accept_one_matching_report(self):
        for profile, mode in (('standalone', 9), ('landmark', 13)):
            for group, group_id in (('P-256', 1), ('SecP256r1MLKEM768', 2)):
                with self.subTest(profile=profile, group=group):
                    scenario = network_scenario(profile, group)
                    self.assertEqual(scenario[1], 'mtc-' + profile)
                    self.assertEqual(scenario[2], group)
                    self.assertIsNone(scenario[5])  # UART case 255
                    uart = report(mode, group_id)
                    attempt = record(uart)
                    associate_client_report(attempt, scenario)
                    self.assertIs(attempt['client_verdict'], uart)
                    self.assertIs(attempt['target_trace'], uart['points'])
                    self.assertTrue(attempt['target_trace_complete'])
                    self.assertNotIn('client_report_error', attempt)

    def test_reconnect_associates_only_second_boot_and_two_attempt_trace(self):
        scenario = (None, 'mtc-reconnect', 'X25519MLKEM768', 'valid', None, None)
        uart = report(17, 3, boot_id='boot-2')
        events = ['time_ready', 'authority_begin', 'authority_end',
                  'landmark_import_begin', 'landmark_import_end', 'connect_begin',
                  'time_ready', 'authority_begin', 'authority_end', 'connect_begin',
                  'cert_begin', 'mtc_parse_begin', 'mtc_parse_end',
                  'merkle_begin', 'merkle_end', 'cosign_begin', 'cosign_end',
                  'peer_key_begin', 'peer_key_end', 'cert_end', 'connect_end',
                  'checks_end', 'application_end', 'run_end']
        uart['points'] = [{'event': name} for name in events]
        attempt = record(report(13, 3), uart)
        attempt['bridge_events'].insert(0, dict(event='retry_rearmed',
            previous_boot_id='boot-1', next_boot_id='boot-2'))
        associate_client_report(attempt, scenario)
        self.assertIs(attempt['client_verdict'], uart)
        self.assertTrue(attempt['target_trace_complete'])
        self.assertEqual(attempt['retry_boot_id'], 'boot-2')
        attempt['bridge_events'].insert(0, dict(event='retry_rearmed',
            previous_boot_id='boot-1', next_boot_id='boot-3'))
        attempt['client_verdict'] = None
        associate_client_report(attempt, scenario)
        self.assertIn('exactly one bounded retry', attempt['client_report_error'])

    def test_missing_scenario_reports_specific_error(self):
        attempt = record(report(9, 1))
        associate_client_report(attempt, None)
        self.assertIn('Missing scenario context', attempt['client_report_error'])
        self.assertIsNone(attempt['client_verdict'])
        self.assertNotIn('target_trace', attempt)

    def test_mode_group_and_case_mismatches_are_rejected(self):
        scenario = network_scenario('standalone', 'P-256')
        for field, value in (('mode', 13), ('group', 2), ('scenario', 1)):
            with self.subTest(field=field):
                uart = report(9, 1)
                uart[field] = value
                attempt = record(uart)
                associate_client_report(attempt, scenario)
                self.assertIn(field + ': expected', attempt['client_report_error'])
                self.assertIsNone(attempt['client_verdict'])
                self.assertNotIn('target_trace', attempt)

    def test_duplicate_reports_are_rejected_even_when_matching(self):
        uart = report(13, 2)
        attempt = record(uart, uart.copy())
        associate_client_report(attempt,
                                network_scenario('landmark', 'SecP256r1MLKEM768'))
        self.assertIn('Duplicate UART reports', attempt['client_report_error'])
        self.assertIsNone(attempt['client_verdict'])

    def test_report_from_other_boot_is_not_associated(self):
        attempt = record(report(9, 1, boot_id='old-boot'))
        associate_client_report(attempt, network_scenario('standalone', 'P-256'))
        self.assertIsNone(attempt['client_verdict'])
        self.assertNotIn('target_trace', attempt)


if __name__ == '__main__':
    unittest.main()
