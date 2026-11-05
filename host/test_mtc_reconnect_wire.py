"""Offline wire checks for the two-connection MTC recovery experiment."""
import hashlib
import unittest

from mtc_reconnect_wire import EXTENSION, identifier_list, inspect_messages


def u16(value):
    return value.to_bytes(2, 'big')


def ext(items):
    body = b''.join(u16(kind) + u16(len(data)) + data for kind, data in items)
    return u16(len(body)) + body


def encoded_id(name):
    result = bytearray()
    for part in map(int, name.split('.')):
        group = [part & 127]
        part >>= 7
        while part:
            group.insert(0, (part & 127) | 128)
            part >>= 7
        result.extend(group)
    return bytes(result)


def ids(*names):
    body = b''.join(bytes([len(raw)]) + raw for raw in map(encoded_id, names))
    return u16(len(body)) + body


def hello(requested):
    return (b'\x03\x03' + b'\0' * 32 + b'\0' +
            u16(2) + b'\x13\x01' + b'\x01\0' +
            ext([(EXTENSION, ids(requested))]))


def certificate(der, marker=True):
    extensions = ext([(EXTENSION, b'')] if marker else [])
    entry = len(der).to_bytes(3, 'big') + der + extensions
    return b'\0' + len(entry).to_bytes(3, 'big') + entry


class WireTests(unittest.TestCase):
    def setUp(self):
        self.ca = '32473.203'
        self.landmark = self.ca + '.1.1.1'
        self.available = ids(self.landmark, self.ca)
        self.expected = {
            'standalone_id': self.ca, 'landmark_id': self.landmark,
            'landmark_der_sha256': hashlib.sha256(b'landmark').hexdigest(),
            'standalone_der_sha256': hashlib.sha256(b'standalone').hexdigest(),
        }
        self.first = self.messages(self.ca + '.2.1.2', b'landmark', 50001)
        self.second = self.messages(self.ca, b'standalone', 50002, finished=True)

    def messages(self, requested, der, port, finished=False):
        client, server = (port, 4443), (4443, port)
        values = [(1, hello(requested), client), (2, b'', server),
                  (8, ext([(EXTENSION, self.available)]), server),
                  (11, certificate(der), server), (15, b'', server),
                  (20, b'', server)]
        if finished:
            values.append((20, b'', client))
        return values

    def test_two_requests_and_markers_match_pinned_credentials(self):
        result = inspect_messages(self.first, self.second, self.expected)
        self.assertEqual(result['status'], 'PASS_EXPERIMENTAL_CODEPOINT')
        self.assertEqual(result['attempts'][0]['requested_ids'], [self.ca + '.2.1.2'])
        self.assertEqual(result['attempts'][1]['selected_id'], self.ca)

    def test_a2_coverage_requires_pinned_first_certificate_and_valid_selection(self):
        expected=dict(self.expected,coverage=True)
        first=self.messages(self.ca+'.2.1.1',b'landmark',50001)[:4]
        result=inspect_messages(first,self.second,expected)
        self.assertEqual(result['attempts'][0]['requested_ids'],[self.ca+'.2.1.1'])
        wrong=list(first)
        wrong[3]=(11,certificate(b'other'),wrong[3][2])
        with self.assertRaisesRegex(ValueError,'pinned fixture'):
            inspect_messages(wrong,self.second,expected)

    def test_wrong_available_order_or_marker_fails(self):
        wrong = list(self.second)
        wrong[2] = (8, ext([(EXTENSION, ids(self.ca, self.landmark))]), wrong[2][2])
        with self.assertRaisesRegex(ValueError, 'requested or available'):
            inspect_messages(self.first, wrong, self.expected)
        wrong = list(self.second)
        wrong[3] = (11, certificate(b'standalone', marker=False), wrong[3][2])
        with self.assertRaisesRegex(ValueError, 'marker'):
            inspect_messages(self.first, wrong, self.expected)

    def test_wrong_first_cert_or_duplicate_extension_fails(self):
        wrong = list(self.first)
        wrong[3] = (11, certificate(b'other'), wrong[3][2])
        with self.assertRaisesRegex(ValueError, 'pinned fixture'):
            inspect_messages(wrong, self.second, self.expected)
        wrong = list(self.first)
        ee = ext([(EXTENSION, self.available), (EXTENSION, self.available)])
        wrong[2] = (8, ee, wrong[2][2])
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            inspect_messages(wrong, self.second, self.expected)

    def test_identifier_bounds_and_canonical_encoding(self):
        self.assertEqual(identifier_list(ids(self.ca)), [self.ca])
        self.assertEqual(identifier_list(b'\0\x02\x01\0'), ['0'])
        for payload in (b'\0\x02\x01\x80', b'\0\x02\x01\x81'):
            with self.assertRaises(ValueError):
                identifier_list(payload)


if __name__ == '__main__':
    unittest.main()
