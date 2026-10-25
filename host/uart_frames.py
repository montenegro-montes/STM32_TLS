"""v3 UART framing shared by the bridge. CRC is error detection, not auth."""
import binascii

HELLO, TIME, ACK, DATA, REPORT = 1, 2, 3, 4, 5
MAX_PAYLOAD = 520
MAX_FRAME = MAX_PAYLOAD + 6

TRACE_NAMES = {
    1: 'time_ready', 2: 'connect_begin', 3: 'connect_end',
    4: 'checks_end', 5: 'application_end', 6: 'run_end',
    7: 'ca_load_begin', 8: 'ca_load_end',
    9: 'authority_begin', 10: 'authority_end',
    11: 'landmark_import_begin', 12: 'landmark_import_end',
    13: 'cert_begin', 14: 'cert_end',
    15: 'mtc_parse_begin', 16: 'mtc_parse_end',
    17: 'merkle_begin', 18: 'merkle_end',
    19: 'cosign_begin', 20: 'cosign_end',
    21: 'landmark_proof_begin', 22: 'landmark_proof_end',
    23: 'peer_key_begin', 24: 'peer_key_end',
    25: 'energy_sync',
    26: 'application_send_end', 27: 'tls_close_begin', 28: 'tls_close_end',
    29: 'local_free_begin', 30: 'local_free_end',
    31: 'uart_tx_drain_end',
}
CHECK_NAMES = (
    'credential', 'native_certificate_verify', 'native_finished_state', 'group',
    'application', 'close', 'cleanup', 'mtc_offered', 'mtc_available', 'handshake',
)


def parse_report(payload):
    if len(payload) < 44 or payload[16] != 1 or payload[18] not in (0, 1):
        raise ValueError('Invalid client report header')
    count = payload[24]
    if count > 40 or len(payload) != 44 + 9 * count or payload[19] & ~3:
        raise ValueError('Invalid client report length or flags')
    if payload[29] not in (0, 1, 2, 3):
        raise ValueError('Invalid client group')
    if payload[19] & 1 and not int.from_bytes(payload[25:29], 'big'):
        raise ValueError('Cycle counter has no reported core clock')
    if payload[17] not in (1, 2, 3, 9, 13):
        raise ValueError('Unknown client mode')
    points = []
    for offset in range(44, len(payload), 9):
        code = payload[offset]
        if code not in TRACE_NAMES:
            raise ValueError('Unknown client trace event')
        points.append(dict(event=TRACE_NAMES[code],
                           target_tick_ms=int.from_bytes(payload[offset+1:offset+5], 'big'),
                           target_cycle32=int.from_bytes(payload[offset+5:offset+9], 'big')))
    checks = int.from_bytes(payload[31:35], 'big')
    mtc = payload[17] in (9, 13)
    if checks & ~((1 << len(CHECK_NAMES)) - 1) or (not mtc and checks):
        raise ValueError('Invalid client check flags')
    if mtc and payload[18] and checks != (1 << len(CHECK_NAMES)) - 1:
        raise ValueError('MTC PASS lacks required client checks')
    return dict(boot_id=payload[:8].hex(), session_id=payload[8:16].hex(),
                version=payload[16], mode=payload[17], group=payload[29],
                scenario=payload[30],
                passed=bool(payload[18]),
                cycle_counter_enabled=bool(payload[19] & 1), overflow=bool(payload[19] & 2),
                result=int.from_bytes(payload[20:24], 'big', signed=True),
                core_clock_hz=int.from_bytes(payload[25:29], 'big'),
                check_mask=checks if mtc else None,
                checks=({name: bool(checks & (1 << i)) for i, name in enumerate(CHECK_NAMES)}
                        if mtc else None),
                mtc_serial=(int.from_bytes(payload[35:43], 'big')
                            if mtc and checks & 1 else None),
                mtc_signer_mask=payload[43] if mtc and checks & 1 else None,
                points=points)


def trace_complete(report):
    """Check the expected ordered target events, not power-sample alignment."""
    if report['overflow'] or not report['passed']:
        return False
    names = [point['event'] for point in report['points']]
    required = ['time_ready', 'connect_begin', 'connect_end', 'checks_end',
                'application_end', 'run_end']
    if report['mode'] in (1, 2, 3):
        required += ['ca_load_begin', 'ca_load_end', 'cert_begin', 'cert_end']
    else:
        required += ['authority_begin', 'authority_end', 'cert_begin', 'cert_end',
                     'mtc_parse_begin', 'mtc_parse_end', 'peer_key_begin', 'peer_key_end']
        if report['mode'] == 9:
            required += ['merkle_begin', 'merkle_end', 'cosign_begin', 'cosign_end']
        else:
            required += ['landmark_import_begin', 'landmark_import_end',
                         'landmark_proof_begin', 'landmark_proof_end']
    if any(names.count(name) != 1 for name in required):
        return False
    positions = {name: names.index(name) for name in required}
    if not all(positions[a] < positions[b] for a, b in zip(required[:6], required[1:6])):
        return False
    for begin, end in (('ca_load_begin', 'ca_load_end'),
                       ('authority_begin', 'authority_end'),
                       ('landmark_import_begin', 'landmark_import_end'),
                       ('cert_begin', 'cert_end'),
                       ('mtc_parse_begin', 'mtc_parse_end'),
                       ('merkle_begin', 'merkle_end'),
                       ('cosign_begin', 'cosign_end'),
                       ('landmark_proof_begin', 'landmark_proof_end'),
                       ('peer_key_begin', 'peer_key_end')):
        if begin in positions and not positions[begin] < positions[end]:
            return False
    preparation = 'ca_load_begin' if report['mode'] in (1, 2, 3) else 'authority_begin'
    if not positions['time_ready'] < positions[preparation] < positions['connect_begin']:
        return False
    if not positions['connect_begin'] < positions['cert_begin'] < positions['cert_end'] < positions['connect_end']:
        return False
    if report['mode'] == 13 and not (positions['authority_end'] <
                                     positions['landmark_import_begin'] <
                                     positions['landmark_import_end'] <
                                     positions['connect_begin']):
        return False
    return True


def encode(kind, payload):
    if len(payload) > MAX_PAYLOAD:
        raise ValueError('UART payload too large')
    body = bytes((3, kind)) + len(payload).to_bytes(2, 'big') + payload
    body += binascii.crc_hqx(body, 0xffff).to_bytes(2, 'big')
    out = bytearray(b'\x7e')
    for value in body:
        if value in (0x7e, 0x7d):
            out.extend((0x7d, value ^ 0x20))
        else:
            out.append(value)
    out.append(0x7e)
    return bytes(out)


class Decoder:
    def __init__(self):
        self.buffer = bytearray()
        self.started = self.escape = self.drop = False
        self.errors = 0

    def feed(self, data):
        frames = []
        for value in data:
            if value == 0x7e:
                if self.started and self.buffer:
                    body = bytes(self.buffer)
                    length = int.from_bytes(body[2:4], 'big') if len(body) >= 4 else -1
                    valid = (not self.drop and not self.escape and len(body) >= 6
                             and body[0] == 3 and 0 <= length <= MAX_PAYLOAD
                             and len(body) == length + 6
                             and binascii.crc_hqx(body[:-2], 0xffff)
                             == int.from_bytes(body[-2:], 'big'))
                    if valid:
                        frames.append((body[1], body[4:-2]))
                    else:
                        self.errors += 1
                self.buffer.clear()
                self.started = True
                self.escape = self.drop = False
                continue
            if not self.started or self.drop:
                continue
            if self.escape:
                value ^= 0x20
                self.escape = False
            elif value == 0x7d:
                self.escape = True
                continue
            if len(self.buffer) >= MAX_FRAME:
                self.drop = True
                continue
            self.buffer.append(value)
        return frames
