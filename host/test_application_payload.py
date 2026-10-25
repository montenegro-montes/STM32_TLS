"""Offline checks for bounded, fragmented application reads."""
import unittest
from application_payload import REQUEST, RESPONSE, receive_request


class FragmentedConnection:
    def __init__(self, data):
        self.data = data

    def recv(self, size):
        block, self.data = self.data[:min(size, 73)], self.data[min(size, 73):]
        return block


class ApplicationPayloadTests(unittest.TestCase):
    def test_size_and_reverse_contract(self):
        self.assertEqual(len(REQUEST), 1000)
        self.assertEqual(len(RESPONSE), 1000)
        self.assertEqual(REQUEST.count(b'\n'), 1)
        self.assertEqual(RESPONSE, REQUEST[:-1][::-1] + b'\n')
        receive_request(FragmentedConnection(REQUEST))

    def test_truncated_and_corrupt_requests_fail(self):
        for data in (REQUEST[:-1], b'x' + REQUEST[1:]):
            with self.assertRaises(RuntimeError):
                receive_request(FragmentedConnection(data))
