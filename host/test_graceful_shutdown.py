"""Prepared mocked shutdown checks; no actual ports, power commands or signals."""
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from graceful_shutdown import close_measurement


class GracefulShutdownTests(unittest.TestCase):
    def test_resources_close_before_power_off(self):
        calls=[]
        meter=SimpleNamespace(info={'identity':'expected'},stop=lambda:calls.append('meter'))
        bridge=SimpleNamespace(stop=lambda:calls.append('bridge'))
        container=SimpleNamespace(stop=lambda:calls.append('container'))
        args=SimpleNamespace(runtime_power_capture=meter,campaign_capture_controller=None,
                             campaign_container=container,_shutdown_bridge=bridge,
                             functional_only=False,meter_backend='stlink-v3pwr',meter_port='/dev/fake')
        with patch('graceful_shutdown.power_off_meter',side_effect=lambda *a:calls.append('off') or True) as off:
            self.assertTrue(close_measurement(args,Path('/unused')))
        self.assertEqual(calls,['meter','container','bridge','off'])
        off.assert_called_once_with(Path('/unused'),'/dev/fake','expected')

    def test_no_meter_mode_does_not_send_power_commands(self):
        args=SimpleNamespace(functional_only=True)
        with patch('graceful_shutdown.power_off_meter') as off:
            self.assertTrue(close_measurement(args,Path('/unused')))
        off.assert_not_called()

    def test_cleanup_error_does_not_skip_other_resources(self):
        bridge=Mock()
        args=SimpleNamespace(runtime_power_capture=None,campaign_capture_controller=None,
            campaign_container=SimpleNamespace(stop=Mock(side_effect=ValueError('failed'))),
            _shutdown_bridge=bridge,functional_only=False,meter_backend='stlink-v3pwr',meter_port='/dev/fake')
        with patch('graceful_shutdown.power_off_meter',return_value=False) as off:
            self.assertFalse(close_measurement(args,Path('/unused')))
        bridge.stop.assert_called_once();off.assert_called_once()


if __name__=='__main__':
    unittest.main()
