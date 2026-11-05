"""Offline exact-byte check of the two MTC recovery TLS handshakes.

This checks the local 0xca34 experiment. It does not assign an IANA codepoint
or verify MTC credential signatures independently of the STM32 verdict.
"""
import hashlib
import json
import re
import shutil
import subprocess


EXTENSION = 0xca34  # Provisional laboratory codepoint.


class Pairs(list):
    """Keep repeated TShark jsonraw keys, including coalesced TLS records."""


def fields(node, name):
    if isinstance(node, Pairs):
        for key, value in node:
            if key == name:
                yield value
            yield from fields(value, name)
    elif isinstance(node, list):
        for value in node:
            yield from fields(value, name)


def raw_messages(pcap, keylog, stream):
    tshark = shutil.which('tshark')
    if not tshark or not re.fullmatch(r'[0-9]+', str(stream)):
        raise ValueError('TShark or unique numeric TCP stream unavailable')
    run = subprocess.run(
        [tshark, '-r', str(pcap), '-o', 'tls.keylog_file:' + str(keylog),
         '-2', '-Y', 'tcp.stream == ' + str(stream) + ' && tls.handshake',
         '-T', 'jsonraw'], capture_output=True, text=True, timeout=60)
    if run.returncode:
        raise ValueError('TShark raw handshake extraction failed: ' + run.stderr[:200])
    try:
        packets = json.loads(run.stdout, object_pairs_hook=Pairs)
        if not isinstance(packets, list) or isinstance(packets, Pairs):
            raise ValueError('Invalid TShark packet array')
        messages = []
        for packet in packets:
            ports = []
            for field in ('tcp.srcport_raw', 'tcp.dstport_raw'):
                values = list(fields(packet, field))
                if len(values) != 1 or not isinstance(values[0], list):
                    raise ValueError('Ambiguous TCP endpoint')
                raw = bytes.fromhex(values[0][0])
                if len(raw) != 2:
                    raise ValueError('Invalid TCP endpoint')
                ports.append(int.from_bytes(raw, 'big'))
            for value in fields(packet, 'tls.handshake_raw'):
                if not isinstance(value, list) or len(value) < 3:
                    raise ValueError('Invalid raw handshake field')
                raw = bytes.fromhex(value[0])
                if (len(raw) < 4 or len(raw) != 4 + int.from_bytes(raw[1:4], 'big') or
                        value[2] != len(raw)):
                    raise ValueError('Incomplete raw handshake message')
                messages.append((raw[0], raw[4:], tuple(ports)))
        return messages
    except (TypeError, KeyError, IndexError, ValueError) as exc:
        raise ValueError('Invalid TShark raw handshake: ' + str(exc)) from exc


def number(data, pos, width):
    if pos + width > len(data):
        raise ValueError('Truncated TLS vector')
    return int.from_bytes(data[pos:pos+width], 'big'), pos + width


def vector(data, pos, width):
    size, pos = number(data, pos, width)
    if pos + size > len(data):
        raise ValueError('Truncated TLS vector body')
    return data[pos:pos+size], pos + size


def extensions(data):
    value, end = vector(data, 0, 2)
    if end != len(data):
        raise ValueError('Trailing TLS extension data')
    found = {}
    pos = 0
    while pos < len(value):
        kind, pos = number(value, pos, 2)
        payload, pos = vector(value, pos, 2)
        if kind in found:
            raise ValueError('Duplicate TLS extension')
        found[kind] = payload
    return found


def hello_extensions(body):
    if len(body) < 34 or body[:2] != b'\x03\x03':
        raise ValueError('Invalid ClientHello legacy version')
    pos = 34
    _, pos = vector(body, pos, 1)  # legacy_session_id
    suites, pos = vector(body, pos, 2)
    compression, pos = vector(body, pos, 1)
    if len(suites) < 2 or len(suites) % 2 or compression != b'\0':
        raise ValueError('Invalid ClientHello suites or compression')
    return extensions(body[pos:])


def certificate_entry(body):
    context, pos = vector(body, 0, 1)
    entries, pos = vector(body, pos, 3)
    if context or pos != len(body):
        raise ValueError('Unsupported Certificate context or trailing data')
    der, pos = vector(entries, 0, 3)
    if not der:
        raise ValueError('Empty CertificateEntry')
    ext = extensions(entries[pos:])
    # The MTC subset uses one server leaf entry.
    if len(entries) != pos + 2 + int.from_bytes(entries[pos:pos+2], 'big'):
        raise ValueError('Multiple or truncated CertificateEntry objects')
    return der, ext


def identifier(data):
    if not 1 <= len(data) <= 32:
        raise ValueError('TrustAnchorID length outside 1..32')
    values = []
    value = 0
    first = True
    for byte in data:
        if first and byte == 0x80 or value >= 1 << 57:
            raise ValueError('Noncanonical or overflowing TrustAnchorID')
        value = (value << 7) | (byte & 127)
        first = bool(byte & 128)
        if not first:
            values.append(value)
            value = 0
            first = True
        else:
            first = False
    if not first:
        raise ValueError('Unfinished TrustAnchorID component')
    return '.'.join(map(str, values))


def identifier_list(payload):
    data, end = vector(payload, 0, 2)
    if end != len(payload) or not data:
        raise ValueError('Invalid TrustAnchorID list length')
    result = []
    pos = 0
    while pos < len(data):
        value, pos = vector(data, pos, 1)
        result.append(identifier(value))
    return result


def inspect_messages(first, second, expected):
    types = [1, 2, 8, 11, 15, 20]
    first_types=[message[0] for message in first]
    if (first_types not in ([types] if not expected.get('coverage') else [types[:4],types[:5],types]) or
            [message[0] for message in second] != types + [20]):
        raise ValueError('Unexpected handshake message sequence in recovery capture')
    for messages in (first, second):
        client, server = messages[0][2]
        if client == server or any(
                ports != ((client, server) if kind == 1 or index == 6 else (server, client))
                for index, (kind, _, ports) in enumerate(messages)):
            raise ValueError('Unexpected handshake endpoint direction')
    ca = expected['standalone_id']
    landmark = expected['landmark_id']
    if landmark != ca + '.1.1.1':
        raise ValueError('Unsupported recovery fixture ID relationship')
    required_landmark = None if expected.get('coverage') else ca + '.1.1.2'
    available = [landmark, ca]
    result = []
    for index, messages in enumerate((first, second)):
        ch = hello_extensions(messages[0][1])
        ee = extensions(messages[2][1])
        der, cert_ext = certificate_entry(messages[3][1])
        if EXTENSION not in ch or EXTENSION not in ee:
            raise ValueError('Missing provisional MTC extension')
        requested = identifier_list(ch[EXTENSION])
        offered = identifier_list(ee[EXTENSION])
        wanted = ([ca + '.2.1.1'] if expected.get('coverage') else [ca + '.2.1.2']) if index == 0 else [ca]
        if requested != wanted or offered != available:
            raise ValueError('Unexpected requested or available TrustAnchorIDs')
        if index == 0 and required_landmark is not None and required_landmark in offered:
            raise ValueError('Initial individual Landmark unexpectedly available')
        if cert_ext.get(EXTENSION) != b'':
            raise ValueError('Missing or nonempty first CertificateEntry marker')
        digest = hashlib.sha256(der).hexdigest()
        if digest != expected['landmark_der_sha256' if index == 0 else 'standalone_der_sha256']:
            raise ValueError('Selected CertificateEntry differs from pinned fixture')
        result.append({'tcp_stream_role': 'initial_landmark' if index == 0 else 'retry_standalone',
                       'requested_ids': requested, 'available_ids': offered,
                       'selected_id': landmark if index == 0 else ca,
                       'certificate_sha256_der': digest, 'empty_first_entry_marker': True})
    return {'status': 'PASS_EXPERIMENTAL_CODEPOINT', 'extension_codepoint': '0xca34',
            'codepoint_status': 'provisional', 'attempts': result,
            'first_client_required_individual_id': required_landmark,
            'first_client_selection': ('rejected: pinned certificate outside retained subtree'
                                       if expected.get('coverage') else
                                       'rejected: required individual Landmark ID absent from EE'),
            'scope': 'Two pinned candidates and one bounded fresh retry; no general TAI-06 conformance claim'}


def inspect_capture(pcap, keylog, first_stream, second_stream, expected):
    if str(first_stream) == str(second_stream):
        raise ValueError('Recovery must use two distinct TCP streams')
    return inspect_messages(raw_messages(pcap, keylog, first_stream),
                            raw_messages(pcap, keylog, second_stream), expected)
