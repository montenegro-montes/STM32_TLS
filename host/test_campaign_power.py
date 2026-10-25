"""Campaign supply controls reuse the existing instrument path, without capture."""
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from reset_measurement_menu import power_on_vout, power_off_vout


class CampaignPowerTests(unittest.TestCase):
    def settings(self, no_meter=False):
        return SimpleNamespace(functional_only=no_meter, legacy_reset=False,
                               meter_backend='stlink-v3pwr', meter_port='/dev/fake', meter_rate=10000)

    def test_supply_preflight_releases_port_without_capture_or_reset(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch('reset_measurement_menu.STLinkCapture') as backend:
            control = backend.return_value
            control.directory = Path(tmp)
            control.prepare.return_value = dict(vout_state_after_prepare='on', voltage_reference_v=3.3)
            self.assertTrue(power_on_vout(self.settings(), Path(tmp)))
            self.assertTrue(power_on_vout(self.settings(), Path(tmp)))
            self.assertEqual(control.prepare.call_count, 2)
            self.assertEqual(control.stop.call_count, 2)
            control.start.assert_not_called()
            control.reset_target.assert_not_called()
            self.assertIn('confirm_power_on', control.prepare.call_args.kwargs)

    def test_supply_failure_stops_and_prevents_success(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch('reset_measurement_menu.STLinkCapture') as backend:
            control = backend.return_value
            control.directory = Path(tmp)
            control.prepare.side_effect = ValueError('VOUT not confirmed')
            self.assertFalse(power_on_vout(self.settings(), Path(tmp)))
            control.stop.assert_called_once()
            control.start.assert_not_called()

    def test_no_meter_mode_never_opens_supply_for_either_operation(self):
        with patch('reset_measurement_menu.STLinkCapture') as backend:
            self.assertFalse(power_on_vout(self.settings(True), Path('/unused')))
            self.assertFalse(power_off_vout(self.settings(True), Path('/unused')))
            backend.assert_not_called()

    def test_campaign_power_off_uses_existing_idle_operation(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch('reset_measurement_menu.STLinkCapture') as backend:
            control = backend.return_value
            control.directory = Path(tmp)
            control.power_off_vout.return_value = dict(vout_state_after_power_off='off')
            self.assertTrue(power_off_vout(self.settings(), Path(tmp)))
            control.power_off_vout.assert_called_once()
            control.stop.assert_called_once()
            control.start.assert_not_called()
            control.reset_target.assert_not_called()
