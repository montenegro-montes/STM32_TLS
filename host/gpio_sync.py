"""Optional pre-TLS TGI probe; software capture remains the default/fallback."""
import time

from runtime_control import SYNC_CAPABILITY


class PowerStart:
    def __init__(self, capture, requested, attempt_id, deadline):
        self.capture = capture
        self.requested = bool(requested and capture is not None)
        self.attempt_id, self.deadline = attempt_id, deadline
        self.started = self.ready = self.hardware = False
        self.probe_at = self.nonce = None
        self.info = dict(requested=self.requested, mode='software' if capture else 'no-meter')

    def fallback(self, reason):
        print('  GPIO synchronization unavailable: ' + reason)
        print('  Continuing with software capture; total energy only. TLS has not started.')
        self.capture = self.capture.software_fallback(reason)
        self.capture.start()
        self.started = self.ready = True
        self.hardware = False
        self.info.update(mode='software', fallback_reason=reason)
        return True

    def advance(self, bridge, state):
        if self.ready:
            return True
        if self.capture is None:
            self.ready = True
            return True
        if not self.started:
            if not self.requested:
                self.capture.start()
                self.started = self.ready = True
                return True
            if not state.get('runtime_capabilities', 0) & SYNC_CAPABILITY:
                return self.fallback('Flashed firmware does not support the optional GPIO probe')
            try:
                print('  Arming V3PWR TGI and checking the optional PF13 cable before TLS.')
                self.capture.start()
            except (OSError, ValueError) as exc:
                return self.fallback(str(exc))
            if self.capture.first.is_set():
                return self.fallback('Samples arrived before the requested GPIO edge')
            self.probe_at = time.monotonic()
            self.nonce = state['runtime_ready_id']
            try:
                bridge.runtime_control.issue_probe(self.attempt_id, self.nonce, self.deadline)
            except (OSError, ValueError) as exc:
                return self.fallback(str(exc))
            self.started = True
            self.info.update(mode='hardware-probe', ready_id=self.nonce)
        if state.get('runtime_ready_id') != self.nonce:
            return self.fallback('Board reset during the synchronization probe')
        try:
            self.capture.check()
        except (OSError, ValueError) as exc:
            return self.fallback(str(exc))
        ack = state.get('runtime_probe_ack')
        matching = (ack and ack.get('attempt_id') == self.attempt_id and
                    ack.get('ready_id') == self.nonce and ack.get('monotonic', 0) >= self.probe_at)
        self.info.update(probe_ack_confirmed=bool(matching),
                         current_samples_received=self.capture.first.is_set())
        first_ns = self.capture.info.get('first_sample_received_monotonic_ns')
        if (matching and self.capture.first.is_set() and isinstance(first_ns, int) and
                first_ns >= int(self.probe_at * 1_000_000_000)):
            synchronization = dict(profile='pf13-single-edge-v1', origin_event='energy_sync',
                                   attempt_id=self.attempt_id, ready_id=self.nonce,
                                   probe_requested_host_monotonic=self.probe_at,
                                   probe_ack_host_monotonic=ack['monotonic'],
                                   first_sample_received_monotonic_ns=first_ns,
                                   sample_zero_assumption='First sample nominally at GPIO edge; latency is uncalibrated')
            self.capture.info['synchronization'] = synchronization
            if isinstance(ack.get('anchor'), dict):
                self.capture.info['campaign_anchor'] = dict(ack['anchor'], ready_id=self.nonce,
                    probe_attempt_id=self.attempt_id, profile='campaign-gpio-cycle-origin-v1')
            self.info.update(mode='hardware', synchronization=synchronization)
            self.ready = self.hardware = True
            print('  GPIO probe acknowledged and current samples received; hardware anchor retained.')
            return True
        if time.monotonic() - self.probe_at >= 3:
            if matching and not self.capture.first.is_set():
                return self.fallback('Board probe ACK received, but no TGI-triggered current samples. '
                                     'Check PF13 -> TGI, common GND and TVCC/T_VCC connected to target VDDIO reference')
            if not matching and self.capture.first.is_set():
                return self.fallback('Current samples arrived, but the board probe ACK is missing or mismatched')
            return self.fallback('No matching probe ACK/current samples; cable may be absent')
        return False
