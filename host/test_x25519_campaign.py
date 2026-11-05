"""Offline checks; no hardware or TLS connection is opened."""
import unittest
from campaign_protocol import request, parse_result, ROW
from reset_measurement_menu import MEASUREMENT_OPTIONS
from scenario_menu import SCENARIOS
from tls_pcap_analyzer import GROUPS
from pcap_layout import campaign_label, campaign_attempt_id
from campaign_analysis import ATTEMPT


class X25519CampaignTests(unittest.TestCase):
    def test_options_append_without_reordering_existing_choices(self):
        self.assertEqual([choice for _, choice in MEASUREMENT_OPTIONS[:6]], [1, 6, 7, 8, 9, 10])
        self.assertEqual([choice for _, choice in MEASUREMENT_OPTIONS[6:]], [11, 12, 13, 15, 17, 18, 16])
        for choice, case in ((11, 'x509'), (12, 'mtc-standalone'),
                             (13, 'mtc-landmark'), (14, 'mtc-landmark-unavailable'),
                             (15, 'mtc-reconnect'), (16, 'mtc-coverage-reconnect'),
                             (17, 'mtc-landmark-expired'), (18, 'mtc-landmark-corrupted')):
            self.assertEqual(SCENARIOS[choice-1][1:4], (case, 'X25519MLKEM768', 'valid'))
            wire = request('00'*8, '11'*8, choice, 5, 30, 30000, True)
            self.assertEqual(wire[17], choice)
            row = parse_result(ROW.pack(bytes(8), 0, 1, choice, 1, 1, 0, 0, 1, 1, 80000000, 3))
            self.assertEqual(row['scenario_choice'], choice)
            identity = campaign_attempt_id('11'*8, 6, 5, campaign_label(case, 'X25519MLKEM768', 'ML-DSA-44'))
            self.assertIsNotNone(ATTEMPT.fullmatch(identity))
        self.assertEqual(GROUPS['X25519MLKEM768'], 4588)

    def test_unknown_choice_still_rejected(self):
        with self.assertRaises(ValueError):
            request('00'*8, '11'*8, 19, 5, 30, 30000, True)
