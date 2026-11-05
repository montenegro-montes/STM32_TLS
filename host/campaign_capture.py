"""Optional campaign current acquisition, gated by the existing PF13/TGI probe."""
import time

from acquisition_analysis import integrate_current_csv
from gpio_sync import PowerStart
from runtime_control import SYNC_CAPABILITY
from stlink_v3pwr import STLinkCapture, MeterThermalLimit


class ManualCaptureRequired(ValueError):
    pass


class ProbeOnly(PowerStart):
    def fallback(self, reason):
        # Campaign policy: do not silently replace an unverified TGI probe with
        # automatic software capture. Release the meter for manual acquisition.
        raise ManualCaptureRequired(reason)


class CampaignCapture:
    def __init__(self, args, bridge, directory, confirm_power_on=None):
        self.args, self.bridge, self.directory = args, bridge, directory
        self.confirm_power_on = confirm_power_on
        self.probe = self.capture = None
        self.probe_control = None
        self.info = dict(mode='manual', status='not_requested', tls_energy_j=None,
                         scope='Whole campaign acquisition, including warmups, setup, pauses and cleanup; not TLS-only energy',
                         trigger_detection='ACK plus samples after a requested PF13 edge; no electrical continuity or edge-timestamp guarantee')

    def start(self):
        if (getattr(self.args, 'functional_only', True) or
                getattr(self.args, 'meter_backend', None) != 'stlink-v3pwr' or
                not getattr(self.args, 'meter_port', None)):
            self.info['reason'] = 'No runner-owned meter; manual acquisition only'
            return
        try:
            if self.args.no_marker:
                raise ManualCaptureRequired('PF13 disabled with --no-marker')
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                state = self.bridge.snapshot()
                if not state.get('process_alive') or not state.get('serial_ready'):
                    raise ManualCaptureRequired('Board bridge unavailable during TGI preflight')
                if state.get('runtime_ready_id'):
                    break
                time.sleep(0.05)
            else:
                raise ManualCaptureRequired('No firmware READY within 20 seconds')
            if not state.get('runtime_capabilities', 0) & SYNC_CAPABILITY:
                raise ManualCaptureRequired('Flashed firmware does not advertise the GPIO probe')
            anchored_firmware = bool(state.get('runtime_capabilities', 0) & 0x0400)
            self.probe = STLinkCapture(self.directory/('power' if anchored_firmware else 'power-probe'), self.args.meter_port,
                                      self.args.meter_rate, trigger_mode='hardware',
                                      settle_seconds=0 if getattr(self.args,'meter_thermal_ready',False) else getattr(self.args,'meter_settle_seconds',180),
                                      reference_temperature=getattr(self.args,'meter_reference_c',None),
                                      cooldown_seconds=getattr(self.args,'meter_cooldown_max_seconds',600))
            self.probe.info.update(campaign_id=self.args.current_campaign_id, role='pre-campaign GPIO probe')
            self.probe.prepare(confirm_power_on=self.confirm_power_on)
            # Finish thermal preparation before starting the short GPIO-probe deadline.
            self.probe.condition_for_measurement()
            self.args.meter_reference_c=self.probe.reference_temperature
            self.args.meter_thermal_ready=True
            probe = ProbeOnly(self.probe, True, self.directory.name+'-probe',
                              time.monotonic()+15)
            self.probe_control = probe
            deadline = time.monotonic()+15
            while not probe.advance(self.bridge, self.bridge.snapshot()):
                if time.monotonic() >= deadline:
                    raise ManualCaptureRequired('TGI probe deadline exceeded')
                time.sleep(0.05)
            self.info['gpio_probe'] = dict(probe.info)
            if anchored_firmware:
                anchor = self.probe.info.get('campaign_anchor')
                if not isinstance(anchor, dict) or not anchor.get('core_clock_hz'):
                    raise ManualCaptureRequired('Firmware advertised an anchor but did not report it')
                self.args.meter_thermal_ready=True
                self.capture, self.probe = self.probe, None
                self.capture.info.update(role='Continuous campaign acquisition from GPIO origin',
                                         warmups_included=True, tls_window_aligned=False)
                self.info.update(mode='automatic', status='recording', probe_confirmed=True,
                                 storage_directory='power', synchronization='Estimated GPIO origin plus free-running MCU cycles',
                                 campaign_anchor=anchor)
                print('  GPIO-origin capture retained across campaign; phase energy will be ESTIMATED, not calibrated.')
                return
            self.probe.stop()
            # Re-arm as one continuous software acquisition: repeated handshake
            # edges must not be interpreted as stream stop/retrigger boundaries.
            self.capture = STLinkCapture(self.directory/'power', self.args.meter_port,
                                        self.args.meter_rate, trigger_mode='software',
                                        settle_seconds=0 if getattr(self.args,'meter_thermal_ready',False) else getattr(self.args,'meter_settle_seconds',180),
                                      reference_temperature=getattr(self.args,'meter_reference_c',None),
                                      cooldown_seconds=getattr(self.args,'meter_cooldown_max_seconds',600))
            self.capture.info.update(campaign_id=self.args.current_campaign_id,
                                     scope=self.info['scope'], warmups_included=True,
                                     tls_window_aligned=False)
            self.capture.prepare(confirm_power_on=self.confirm_power_on)
            self.capture.start()
            self.args.meter_thermal_ready=True
            self.info.update(mode='automatic', status='recording', probe_confirmed=True,
                             storage_directory='power', synchronization='PF13/TGI probe confirmed; campaign sample timeline is not aligned to TLS edges')
            print('  PF13/TGI probe confirmed. Automatic continuous current capture is running.')
            print('  Saving power/current.csv; warmups and pauses are included. No TLS-only energy inference.')
        except (OSError, ValueError, RuntimeError) as exc:
            if isinstance(exc,MeterThermalLimit):
                self.stop()
                raise
            if self.probe_control is not None:
                self.info['gpio_probe'] = dict(self.probe_control.info)
            self.stop()
            self.info.update(mode='manual', status='unavailable', reason=str(exc))
            print('  Automatic current capture unavailable: '+str(exc))
            print('  MANUAL CAPTURE: meter port released. Start capture in CubeMonitor-Power if needed.')
            answer = input('  [Enter] Continue with manual capture / [b] Cancel campaign: ').strip().lower()
            if answer == 'b':
                raise ValueError('Campaign cancelled before TLS after unavailable automatic capture')

    def check(self):
        if self.info['mode'] == 'automatic' and self.info['status'] == 'recording':
            try:
                self.capture.check()
            except (OSError, ValueError, RuntimeError) as exc:
                self.info.update(status='failed', error=str(exc))
                self.stop()
                print('  Current capture failed; TLS evidence continues. Energy will be unavailable: '+str(exc))

    def stop(self):
        for capture, key in ((self.probe, 'probe_capture'), (self.capture, 'capture')):
            if capture is not None:
                try:
                    self.info[key] = capture.stop()
                    final=self.info[key].get('temperature_after_acquisition') or {}
                    if final.get('status')=='AVAILABLE':
                        self.args.meter_last_temperature_c=final['temperature_c']
                except (OSError, ValueError, RuntimeError) as exc:
                    self.info.update(status='failed', error=str(exc))
        if self.info['mode'] == 'automatic' and self.info['status'] == 'recording':
            metadata = self.info.get('capture', {})
            if metadata.get('complete') and not metadata.get('error'):
                try:
                    self.info['metrics'] = integrate_current_csv(
                        self.directory/'power/current.csv', self.args.meter_rate,
                        metadata['voltage_reference_v'], metadata['samples'])
                    self.info['status'] = 'complete'
                except (OSError, ValueError, KeyError, ArithmeticError) as exc:
                    self.info.update(status='failed', error=str(exc))
            elif (metadata.get('end_received') and metadata.get('samples') and
                  metadata.get('missing_samples') and not metadata.get('error')):
                self.info.update(status='partial', error='Known sample gaps; whole-campaign energy unavailable')
            else:
                self.info.update(status='incomplete', error='No complete loss-free current stream')
        return self.info
