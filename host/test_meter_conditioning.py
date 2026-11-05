"""Prepared mocked checks; no instrument, Docker, acquisition or real waiting."""
from pathlib import Path
import unittest
from io import StringIO
from unittest.mock import patch

from stlink_v3pwr import STLinkCapture, reusable_thermal_reference, thermal_stability


class ConditioningTests(unittest.TestCase):
    def capture(self, seconds=0):
        capture=STLinkCapture(Path('/unused'),'/dev/fake',settle_seconds=seconds)
        capture.info['voltage_reference_v']=3.3
        return capture

    def test_recent_stable_capture_reuses_reference_and_still_calibrates(self):
        now=1_000_000_000_000
        prior=dict(complete=True,identity='meter',port='/dev/fake',sample_rate_hz=20000,
                   voltage_reference_v=3.3,missing_samples=0,error=None,
                   automatic_calibrations_during_capture=0,storage_directory='power',
                   meter_conditioning=dict(status='PREPARED_NOT_ACCURACY_VALIDATED',
                       stability={'stable':True},reference_temperature_c=38.0),
                   temperature_after_acquisition=dict(status='AVAILABLE',
                       temperature_c=38.1,monotonic_ns=now-10_000_000_000))
        current=dict(identity='meter',port='/dev/fake',sample_rate_hz=20000,
                     voltage_reference_v=3.3)
        reading=dict(status='AVAILABLE',temperature_c=38.2,monotonic_ns=now)
        self.assertEqual(reusable_thermal_reference(prior,current,reading,now),(38.0,None))
        capture=STLinkCapture(Path('/unused'),'/dev/fake',settle_seconds=180,
                              conditioning_reuse=prior)
        capture.info.update(current)
        with patch.object(capture,'temperature',return_value=reading), \
             patch.object(capture,'wait_for_cooling') as wait, \
             patch.object(capture,'_command',return_value='ack calib') as command, \
             patch.object(capture,'_query',side_effect=['on','3.3']), \
             patch('stlink_v3pwr.time.monotonic_ns',return_value=now), \
             patch('stlink_v3pwr.time.sleep') as sleep:
            capture.condition_for_measurement()
        wait.assert_not_called()
        command.assert_called_once_with('calib')
        sleep.assert_called_once_with(1.2)
        self.assertTrue(capture.info['meter_conditioning']['reuse_from_previous'])

    def test_short_old_capture_can_use_post_calibration_temperature(self):
        now=1_000_000_000_000
        prior=dict(complete=True,identity='meter',port='/dev/fake',sample_rate_hz=20000,
                   voltage_reference_v=3.3,missing_samples=0,error=None,
                   automatic_calibrations_during_capture=0,
                   stop_command_monotonic_ns=now-10_000_000_000,
                   meter_conditioning=dict(status='PREPARED_NOT_ACCURACY_VALIDATED',
                       stability={'stable':True},reference_temperature_c=38.0,
                       temperature_after_calibration=dict(status='AVAILABLE',
                           temperature_c=38.1,monotonic_ns=now-15_000_000_000)),
                   temperature_after_acquisition=dict(status='UNAVAILABLE',reason='ack stop'))
        current=dict(identity='meter',port='/dev/fake',sample_rate_hz=20000,
                     voltage_reference_v=3.3)
        reading=dict(status='AVAILABLE',temperature_c=38.2,monotonic_ns=now)
        self.assertEqual(reusable_thermal_reference(prior,current,reading,now),(38.0,None))

    def test_delayed_stop_ack_is_ignored_only_during_stop(self):
        capture=self.capture()
        capture.closed=True
        capture.start_requested=True
        capture.commands=StringIO()
        with patch.object(capture,'_send'), patch.object(capture,'_line',
                side_effect=[b'ack stop\r\n',b'ack temp 38.0\r\n']):
            reply=capture._command('temp degc refresh')
        self.assertEqual(reply,'ack temp 38.0')
        self.assertIn('stop_ack_received_monotonic_ns',capture.info)

    def test_reuse_rejects_changed_meter_and_stale_temperature(self):
        now=1_000_000_000_000
        prior=dict(complete=True,identity='meter',port='/dev/fake',sample_rate_hz=20000,
                   voltage_reference_v=3.3,missing_samples=0,error=None,
                   automatic_calibrations_during_capture=0,
                   meter_conditioning=dict(status='PREPARED_NOT_ACCURACY_VALIDATED',
                       stability={'stable':True},reference_temperature_c=38.0),
                   temperature_after_acquisition=dict(status='AVAILABLE',
                       temperature_c=38.0,monotonic_ns=now-301_000_000_000))
        current=dict(identity='meter',port='/dev/fake',sample_rate_hz=20000,
                     voltage_reference_v=3.3)
        reading=dict(status='AVAILABLE',temperature_c=38.0,monotonic_ns=now)
        self.assertIsNone(reusable_thermal_reference(prior,current,reading,now)[0])
        prior['temperature_after_acquisition']['monotonic_ns']=now-1_000_000_000
        current['identity']='other'
        self.assertIsNone(reusable_thermal_reference(prior,current,reading,now)[0])

    def test_zero_wait_still_calibrates_once_and_checks_power(self):
        capture=self.capture()
        with patch.object(capture,'temperature',return_value={'status':'AVAILABLE','temperature_c':25}), \
             patch.object(capture,'wait_for_cooling',return_value=25), \
             patch.object(capture,'_command',return_value='ack calib') as command, \
             patch.object(capture,'_query',side_effect=['on','3.3']), \
             patch('stlink_v3pwr.time.sleep') as sleep:
            capture.condition_for_measurement()
            capture.condition_for_measurement()
        command.assert_called_once_with('calib')
        sleep.assert_called_once_with(1.2)
        self.assertTrue(capture.conditioned)
        self.assertFalse(capture.start_requested)

    def test_supply_change_prevents_capture(self):
        capture=self.capture()
        with patch.object(capture,'temperature',return_value={'status':'AVAILABLE','temperature_c':25}), \
             patch.object(capture,'wait_for_cooling',return_value=25), \
             patch.object(capture,'_command',return_value='ack calib'), \
             patch.object(capture,'_query',side_effect=['on','3.2']), \
             patch('stlink_v3pwr.time.sleep'):
            with self.assertRaisesRegex(ValueError,'reference changed'):
                capture.condition_for_measurement()
        self.assertFalse(capture.conditioned)

    def test_conditioning_during_acquisition_is_forbidden(self):
        capture=self.capture();capture.start_requested=True
        with patch.object(capture,'_command') as command:
            with self.assertRaisesRegex(ValueError,'during acquisition'):
                capture.condition_for_measurement()
        command.assert_not_called()

    def test_high_but_stable_temperature_is_accepted(self):
        observations=[dict(status='AVAILABLE',temperature_c=value,monotonic_ns=index*30_000_000_000)
                      for index,value in enumerate((35,35,35.1,35))]
        self.assertTrue(thermal_stability(observations)['stable'])

    def test_rising_and_short_windows_are_rejected(self):
        observations=[dict(status='AVAILABLE',temperature_c=30+index*0.3,monotonic_ns=index*30_000_000_000)
                      for index in range(4)]
        self.assertFalse(thermal_stability(observations)['stable'])
        self.assertFalse(thermal_stability(observations[:3])['stable'])

    def test_stability_timeout_and_missing_temperature_stop(self):
        capture=self.capture();capture.cooldown_seconds=0
        with self.assertRaisesRegex(ValueError,'did not stabilize'):
            capture.wait_for_cooling({'status':'AVAILABLE','temperature_c':35,'monotonic_ns':0},
                                     {'temperature_observations':[]})
        with self.assertRaisesRegex(ValueError,'Temperature unavailable'):
            capture.wait_for_cooling({'status':'UNAVAILABLE'},{'temperature_observations':[]})

    def test_invalid_wait_is_rejected(self):
        for value in (-1,1801,float('nan')):
            with self.assertRaises(ValueError):self.capture(value)


if __name__=='__main__':
    unittest.main()
