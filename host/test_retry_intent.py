"""Offline bounds for the new UART retry permission signal."""
import unittest

from uart_frames import RETRY_INTENT, RETRY_ACK
from uart_tcp_bridge import valid_retry_intent


class RetryIntentTests(unittest.TestCase):
    def test_frame_type_and_exact_boot_session_binding(self):
        self.assertEqual(RETRY_INTENT, 21)
        self.assertEqual(RETRY_ACK, 22)
        boot, session = bytes.fromhex('0102030405060708'), bytes.fromhex('1112131415161718')
        payload = boot + session + b'\x01'
        self.assertTrue(valid_retry_intent(payload, boot, session, 'attempt', True, 'ACTIVE'))
        self.assertTrue(valid_retry_intent(payload, boot, session, 'attempt', True, 'WAIT_BOOT'))
        self.assertTrue(valid_retry_intent(boot+session+b'\x02',boot,session,'attempt',True,'ACTIVE'))
        for bad in (boot + session + b'\x03', boot + session,
                    b'wrong___' + session + b'\x01', boot + b'wrong___' + b'\x01'):
            self.assertFalse(valid_retry_intent(bad, boot, session, 'attempt', True, 'ACTIVE'))
        self.assertFalse(valid_retry_intent(payload, boot, session, None, True, 'ACTIVE'))
        self.assertFalse(valid_retry_intent(payload, boot, session, 'attempt', False, 'ACTIVE'))
        self.assertFalse(valid_retry_intent(payload, boot, session, 'attempt', True, 'WAIT_SELECTION'))


if __name__ == '__main__':
    unittest.main()
