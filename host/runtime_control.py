"""One-shot, reset-bound runtime selection for the optional measurement menu.

Files are host-local IPC; UART CRC/IDs detect mistakes, not hostile peers.
"""
import math
import time
from session_control import SessionControl
from campaign_protocol import request, next_payload

READY, SELECT, SELECT_ACK = 6, 7, 8
SYNC_PROBE, SYNC_PROBE_ACK = 9, 10
BAUD_REQUEST, BAUD_ACK, BAUD_CONFIRM, BAUD_CONFIRM_ACK = 23, 24, 25, 26
BOOTSTRAP_BAUD = 115200
SWEEP_BAUDS = (BOOTSTRAP_BAUD, 230400, 460800, 921600)
SYNC_CAPABILITY = 0x8000
VERSION = 1


class RuntimeControl(SessionControl):
    def issue_campaign(self, attempt_id, ready_id, campaign, deadline):
        wire = request(ready_id, **campaign)
        self._campaign_command(dict(command='campaign', attempt_id=attempt_id, ready_id=ready_id,
                                    campaign=campaign, payload=wire.hex()), deadline)

    def issue_campaign_go(self, attempt_id, campaign, index, deadline):
        wire = next_payload(campaign['campaign_id'], index, campaign['warmups'])
        self._campaign_command(dict(command='campaign_go', attempt_id=attempt_id,
                                    campaign_id=campaign['campaign_id'], index=index, payload=wire.hex()), deadline)

    def _campaign_command(self, item, deadline):
        if not item['attempt_id'] or not math.isfinite(deadline) or deadline <= time.monotonic():
            raise ValueError('Invalid campaign command deadline')
        with self.locked():
            self.write(dict(item, state='armed', deadline_monotonic=deadline))

    def take_campaign_command(self, ready_id, campaign_id=None, index=None):
        with self.locked():
            item = self.read()
            if item.get('state') != 'armed' or time.monotonic() >= item.get('deadline_monotonic', 0):
                return None
            if item.get('command') == 'campaign' and campaign_id is None and item.get('ready_id') == ready_id:
                expected = request(ready_id, **item['campaign'])
            elif (item.get('command') == 'campaign_go' and campaign_id is not None and
                  item.get('campaign_id') == campaign_id and item.get('index') == index):
                expected = bytes.fromhex(campaign_id) + int(index).to_bytes(2, 'big') + bytes.fromhex(item['payload'])[-1:]
            else:
                return None
            if bytes.fromhex(item.get('payload', '')) != expected:
                raise ValueError('Campaign IPC payload mismatch')
            item['state'] = 'consumed'
            self.write(item)
            return item

    def issue_selection(self, attempt_id, ready_id, choice, deadline, hardware_trigger=False):
        if (not attempt_id or len(bytes.fromhex(ready_id)) != 8 or
                choice not in range(1, 19) or not math.isfinite(deadline) or
                deadline <= time.monotonic() or type(hardware_trigger) is not bool):
            raise ValueError('Invalid runtime selection')
        with self.locked():
            self.write(dict(state='armed', attempt_id=attempt_id,
                            ready_id=ready_id, choice=choice,
                            hardware_trigger=hardware_trigger,
                            deadline_monotonic=deadline))

    def issue_probe(self, attempt_id, ready_id, deadline, calibration=False):
        if (not attempt_id or len(bytes.fromhex(ready_id)) != 8 or
                not math.isfinite(deadline) or deadline <= time.monotonic()):
            raise ValueError('Invalid reset-bound synchronization probe')
        with self.locked():
            self.write(dict(state='armed', command='sync_probe', attempt_id=attempt_id,
                            ready_id=ready_id, calibration=bool(calibration), deadline_monotonic=deadline))

    def take_selection(self, ready_id):
        with self.locked():
            item = self.read()
            deadline = item.get('deadline_monotonic')
            if (item.get('state') != 'armed' or item.get('ready_id') != ready_id or
                    item.get('command') not in (None, 'sync_probe') or
                    (item.get('command') != 'sync_probe' and
                     (item.get('choice') not in range(1, 19) or
                      type(item.get('hardware_trigger', False)) is not bool)) or
                    not isinstance(deadline, (int, float)) or
                    not math.isfinite(deadline) or time.monotonic() >= deadline):
                return None
            item['state'] = 'consumed'
            self.write(item)
            return item
