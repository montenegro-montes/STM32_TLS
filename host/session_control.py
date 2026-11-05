"""Host-only, attempt-bound TCP permission. No TLS or UART wire-format changes."""
from contextlib import contextmanager
import fcntl
import json
import math
import os
from pathlib import Path
import time
import uuid


class SessionControl:
    def __init__(self, path):
        self.path = Path(path)
        self.lock_path = self.path.with_suffix(self.path.suffix + '.lock')

    @contextmanager
    def locked(self):
        with self.lock_path.open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def read(self):
        try:
            record = json.loads(self.path.read_text())
            if not isinstance(record, dict):
                raise ValueError('Invalid session control record')
            return record
        except FileNotFoundError:
            return {}

    def write(self, value):
        temporary = self.path.with_name(self.path.name + '.' + uuid.uuid4().hex + '.tmp')
        with temporary.open('x') as stream:
            json.dump(value, stream)
            stream.write('\n')
        temporary.chmod(0o600)
        os.replace(temporary, self.path)

    def revoke(self):
        with self.locked():
            self.write({'state': 'revoked', 'at_monotonic': time.monotonic()})

    def issue(self, attempt_id, boot_id, deadline, allow_retry=False):
        if not attempt_id or len(bytes.fromhex(boot_id)) != 8:
            raise ValueError('A permission needs an attempt ID and an eight-byte boot ID')
        if not math.isfinite(deadline) or deadline <= time.monotonic():
            raise ValueError('Permission deadline has already expired')
        with self.locked():
            if deadline <= time.monotonic():
                raise ValueError('Permission expired while waiting for control lock')
            self.write({'state': 'armed', 'token': uuid.uuid4().hex,
                        'attempt_id': attempt_id, 'boot_id': boot_id,
                        'deadline_monotonic': deadline,
                        'allow_retry': bool(allow_retry), 'retry_used': False})

    def rearm_retry(self, old_boot_id, new_boot_id):
        # One fresh socket only, under the same attempt and original deadline.
        if old_boot_id == new_boot_id or len(bytes.fromhex(new_boot_id)) != 8:
            return False
        with self.locked():
            record = self.read()
            deadline = record.get('deadline_monotonic')
            valid = (record.get('state') == 'consumed' and
                     record.get('allow_retry') is True and
                     record.get('retry_used') is False and
                     record.get('boot_id') == old_boot_id and
                     isinstance(deadline, (int, float)) and math.isfinite(deadline) and
                     time.monotonic() < deadline)
            if not valid:
                return False
            record['state'] = 'armed'
            record['boot_id'] = new_boot_id
            record['retry_used'] = True
            self.write(record)
            return True

    @contextmanager
    def claim(self, boot_id):
        # Serialize revocation with connect/TIME. The caller keeps this bounded.
        with self.locked():
            record = self.read()
            deadline = record.get('deadline_monotonic')
            valid = (record.get('state') == 'armed' and
                     record.get('boot_id') == boot_id and record.get('attempt_id') and
                     isinstance(deadline, (int, float)) and math.isfinite(deadline) and
                     time.monotonic() < deadline)
            if not valid:
                yield None
                return
            record['state'] = 'consumed'
            record['consumed_monotonic'] = time.monotonic()
            self.write(record)
            # A failed TCP connect consumes the attempt too; it is never retried
            # against another server under the same permission.
            yield record
