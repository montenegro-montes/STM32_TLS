"""One permission may authorize at most one fresh retry TCP session."""
from pathlib import Path
import tempfile
import time
import unittest

from session_control import SessionControl


class RetryPermissionTests(unittest.TestCase):
    def test_exactly_one_rearm_with_original_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            control = SessionControl(Path(directory) / 'permit.json')
            first, second, third = ('01'*8, '02'*8, '03'*8)
            deadline = time.monotonic() + 30
            control.issue('attempt', first, deadline, allow_retry=True)
            with control.claim(first) as granted:
                self.assertEqual(granted['attempt_id'], 'attempt')
            self.assertFalse(control.rearm_retry(first, first))
            self.assertTrue(control.rearm_retry(first, second))
            self.assertEqual(control.read()['deadline_monotonic'], deadline)
            with control.claim(second) as granted:
                self.assertEqual(granted['attempt_id'], 'attempt')
            self.assertFalse(control.rearm_retry(second, third))
            with control.claim(third) as denied:
                self.assertIsNone(denied)

    def test_legacy_permission_cannot_rearm(self):
        with tempfile.TemporaryDirectory() as directory:
            control = SessionControl(Path(directory) / 'permit.json')
            control.issue('attempt', '01'*8, time.monotonic()+30)
            with control.claim('01'*8) as granted:
                self.assertIsNotNone(granted)
            self.assertFalse(control.rearm_retry('01'*8, '02'*8))


if __name__ == '__main__':
    unittest.main()
