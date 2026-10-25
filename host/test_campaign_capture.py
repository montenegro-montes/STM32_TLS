"""Campaign current acquisition using simulated instruments and framed probe ACKs."""
from itertools import count
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from campaign_capture import CampaignCapture
from runtime_control import SYNC_CAPABILITY


class FakeCapture:
    def __init__(self, directory, port, rate, trigger_mode):
        self.directory, self.trigger_mode = directory, trigger_mode
        self.first = threading.Event()
        self.info = dict(voltage_reference_v=3.3, samples=3, complete=True)
        self.closed = self.started = False
        self.error = None

    def prepare(self, **unused):
        self.directory.mkdir()
        return self.info

    def start(self):
        self.started = True
        if self.trigger_mode == 'software':
            (self.directory/'current.csv').write_text(
                'record_id,time_s,current_a,voltage_reference_v\n'
                '0,0,0.01,3.3\n1,0.001,0.02,3.3\n2,0.002,0.01,3.3\n')
            self.first.set()

    def check(self):
        if self.error:
            raise ValueError(self.error)

    def stop(self):
        self.closed = True
        return dict(self.info, error=self.error)


class CampaignCaptureTests(unittest.TestCase):
    def settings(self, no_meter=False):
        return SimpleNamespace(functional_only=no_meter, meter_backend='stlink-v3pwr',
                               meter_port='/dev/fake', meter_rate=1000, no_marker=False,
                               current_campaign_id='11'*8)

    def setup_case(self, directory, acknowledge=True, early=False):
        instruments = []
        state = dict(process_alive=True, serial_ready=True, runtime_ready_id='22'*8,
                     runtime_capabilities=SYNC_CAPABILITY)
        def factory(*args, **kwargs):
            instrument = FakeCapture(*args, **kwargs)
            instruments.append(instrument)
            if early:
                instrument.first.set()
            return instrument
        def probe(identity, nonce, deadline):
            if acknowledge:
                state['runtime_probe_ack'] = dict(attempt_id=identity, ready_id=nonce,
                                                  monotonic=time.monotonic())
                instruments[0].info['first_sample_received_monotonic_ns'] = time.monotonic_ns()
                instruments[0].first.set()
        bridge = SimpleNamespace(snapshot=lambda: state,
                                 runtime_control=SimpleNamespace(issue_probe=Mock(side_effect=probe)))
        controller = CampaignCapture(self.settings(), bridge, directory)
        return controller, instruments, factory

    def test_confirmed_probe_then_continuous_capture_and_energy(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller, instruments, factory = self.setup_case(Path(tmp))
            with patch('campaign_capture.STLinkCapture', side_effect=factory), patch('builtins.input') as ask:
                controller.start()
            ask.assert_not_called()
            self.assertEqual(controller.info['mode'], 'automatic')
            self.assertEqual([i.trigger_mode for i in instruments], ['hardware','software'])
            self.assertTrue(instruments[0].closed)
            self.assertFalse(instruments[1].closed)
            result = controller.stop()
            self.assertEqual(result['status'], 'complete')
            self.assertAlmostEqual(result['metrics']['acquisition_energy_j'], 0.000099)
            self.assertIsNone(result['tls_energy_j'])

    def test_anchored_firmware_retains_hardware_capture_without_software_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller,instruments,factory=self.setup_case(Path(tmp))
            state=controller.bridge.snapshot();state['runtime_capabilities'] |= 0x0400
            original=controller.bridge.runtime_control.issue_probe.side_effect
            def probe(*args):
                original(*args)
                state['runtime_probe_ack']['anchor']=dict(target_tick_ms=12,target_cycle32=340,
                                                          core_clock_hz=80000000)
            controller.bridge.runtime_control.issue_probe.side_effect=probe
            with patch('campaign_capture.STLinkCapture',side_effect=factory),patch('builtins.input') as ask:
                controller.start()
            ask.assert_not_called()
            self.assertEqual(controller.info['mode'],'automatic')
            self.assertEqual(len(instruments),1)
            self.assertIs(controller.capture,instruments[0])
            self.assertEqual(instruments[0].trigger_mode,'hardware')
            self.assertFalse(instruments[0].closed)
            self.assertEqual(controller.info['campaign_anchor']['core_clock_hz'],80000000)

    def test_absent_cable_falls_back_to_manual_and_never_starts_continuous_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller, instruments, factory = self.setup_case(Path(tmp), acknowledge=False)
            clock = count(100, 0.1)
            with patch('campaign_capture.STLinkCapture', side_effect=factory), \
                    patch('campaign_capture.time.monotonic', side_effect=lambda: next(clock)), \
                    patch('campaign_capture.time.sleep'), patch('builtins.input', return_value='') as ask:
                controller.start()
            ask.assert_called_once()
            self.assertEqual(controller.info['mode'], 'manual')
            self.assertEqual(len(instruments), 1)
            self.assertTrue(instruments[0].closed)
            self.assertNotIn('metrics', controller.stop())

    def test_samples_before_probe_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller, instruments, factory = self.setup_case(Path(tmp), early=True)
            with patch('campaign_capture.STLinkCapture', side_effect=factory), \
                    patch('builtins.input', return_value=''):
                controller.start()
            self.assertEqual(controller.info['mode'], 'manual')
            self.assertIn('before', controller.info['reason'])
            self.assertEqual(len(instruments), 1)

    def test_no_meter_skips_probe_instrument_and_prompt(self):
        controller = CampaignCapture(self.settings(True), Mock(), Path('/unused'))
        with patch('campaign_capture.STLinkCapture') as factory, patch('builtins.input') as ask:
            controller.start()
        factory.assert_not_called()
        ask.assert_not_called()
        self.assertIsNone(controller.stop()['tls_energy_j'])

    def test_stream_failure_preserves_tls_operation_but_no_energy(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller, instruments, factory = self.setup_case(Path(tmp))
            with patch('campaign_capture.STLinkCapture', side_effect=factory):
                controller.start()
            instruments[1].error = 'device disconnected'
            controller.check()
            self.assertEqual(controller.info['status'], 'failed')
            self.assertNotIn('metrics', controller.stop())

    def test_missing_samples_prevent_energy(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller, instruments, factory = self.setup_case(Path(tmp))
            with patch('campaign_capture.STLinkCapture', side_effect=factory):
                controller.start()
            instruments[1].info['complete'] = False
            self.assertEqual(controller.stop()['status'], 'incomplete')
            self.assertNotIn('metrics', controller.info)
