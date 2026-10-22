import unittest

from mtc_network_run import network_scenario
from scenario_menu import associate_client_report


def report(mode, group, case=255, boot_id='boot-1'):
    prefix = ['time_ready', 'authority_begin', 'authority_end']
    if mode == 13:
        prefix += ['landmark_import_begin', 'landmark_import_end']
    middle = ['connect_begin', 'cert_begin', 'mtc_parse_begin',
              'mtc_parse_end']
    if mode == 9:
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
            'points': [{'event': event} for event in events]}


def record(*reports):
    return {'confirmed_boot_id': 'boot-1', 'client_verdict': None,
            'bridge_events': [{'event': 'client_report', 'report': item}
                              for item in reports]}


class MTCReportAssociationTests(unittest.TestCase):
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
