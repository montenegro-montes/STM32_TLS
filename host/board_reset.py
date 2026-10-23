"""Optional meter power cycle before capture; a command ACK is not a board reset verdict."""
import time


class BoardReset:
    def __init__(self, capture, automatic=False):
        self.capture = capture
        self.automatic = bool(automatic and capture is not None)
        self.sent = self.confirmed = self.manual_prompted = False
        self.before = self.requested_at = None
        self.info = dict(mode='automatic-power-cycle' if self.automatic else 'manual',
                         fresh_ready_confirmed=False)

    def advance(self, state):
        if not self.automatic or self.confirmed:
            return True
        if not self.sent:
            self.before = state.get('runtime_ready_id')
            self.requested_at = time.monotonic()
            self.sent = True
            self.info.update(previous_ready_id=self.before, requested_monotonic=self.requested_at)
            print('  AUTO RESET - cycling target power for 100 ms before acquisition.')
            try:
                self.info['instrument'] = dict(self.capture.reset_target())
            except (OSError, ValueError) as exc:
                self.info['command_error'] = str(exc)
                self.manual('Automatic reset command was not confirmed: ' + str(exc))
            # Refresh the bridge snapshot before accepting any READY.
            return False
        nonce = state.get('runtime_ready_id')
        observed = state.get('runtime_ready_monotonic')
        if (nonce and nonce != self.before and isinstance(observed, (int, float)) and
                observed >= self.requested_at):
            self.confirmed = True
            self.info.update(fresh_ready_confirmed=True, ready_id=nonce,
                             ready_observed_monotonic=observed,
                             result='manual-recovery' if self.manual_prompted else 'fresh-ready-after-power-cycle')
            print('  NEW BOARD READY confirmed. Starting capture and TLS selection.')
            return True
        if time.monotonic() - self.requested_at >= 8 and not self.manual_prompted:
            self.manual('No new READY after the power cycle; another supply may keep the MCU powered.')
        return False

    def manual(self, reason):
        self.manual_prompted = True
        self.info.update(manual_fallback_reason=reason)
        print('  ' + reason)
        print('  RESET the Nucleo manually once. Waiting for a NEW READY; TLS/capture remain blocked.')
