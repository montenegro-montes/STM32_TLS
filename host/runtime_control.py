"""One-shot, reset-bound runtime selection for the optional measurement menu.

Files are host-local IPC; UART CRC/IDs detect mistakes, not hostile peers.
"""
import math
import time
from session_control import SessionControl

READY, SELECT, SELECT_ACK = 6, 7, 8
SYNC_PROBE, SYNC_PROBE_ACK = 9, 10
SYNC_CAPABILITY = 0x8000
VERSION = 1


class RuntimeControl(SessionControl):
    def issue_selection(self, attempt_id, ready_id, choice, deadline, hardware_trigger=False):
        if (not attempt_id or len(bytes.fromhex(ready_id)) != 8 or
                choice not in range(1, 11) or not math.isfinite(deadline) or
                deadline <= time.monotonic() or type(hardware_trigger) is not bool):
            raise ValueError('Invalid runtime selection')
        with self.locked():
            self.write(dict(state='armed', attempt_id=attempt_id,
                            ready_id=ready_id, choice=choice,
                            hardware_trigger=hardware_trigger,
                            deadline_monotonic=deadline))

    def issue_probe(self, attempt_id, ready_id, deadline):
        if (not attempt_id or len(bytes.fromhex(ready_id)) != 8 or
                not math.isfinite(deadline) or deadline <= time.monotonic()):
            raise ValueError('Invalid reset-bound synchronization probe')
        with self.locked():
            self.write(dict(state='armed', command='sync_probe', attempt_id=attempt_id,
                            ready_id=ready_id, deadline_monotonic=deadline))

    def take_selection(self, ready_id):
        with self.locked():
            item = self.read()
            deadline = item.get('deadline_monotonic')
            if (item.get('state') != 'armed' or item.get('ready_id') != ready_id or
                    item.get('command') not in (None, 'sync_probe') or
                    (item.get('command') != 'sync_probe' and
                     (item.get('choice') not in range(1, 11) or
                      type(item.get('hardware_trigger', False)) is not bool)) or
                    not isinstance(deadline, (int, float)) or
                    not math.isfinite(deadline) or time.monotonic() >= deadline):
                return None
            item['state'] = 'consumed'
            self.write(item)
            return item
