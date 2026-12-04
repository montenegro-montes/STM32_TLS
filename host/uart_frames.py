"""v3 UART framing shared by the bridge. CRC is error detection, not auth."""
import binascii

HELLO, TIME, ACK, DATA, REPORT = 1, 2, 3, 4, 5
RETRY_INTENT = 21
RETRY_ACK = 22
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
    if len(payload) < 44 or payload[16] not in (1, 2) or payload[18] not in (0, 1):
        raise ValueError('Invalid client report header')
    base = 48 if payload[16] == 2 else 44
    count = payload[24]
    if count > 40 or len(payload) != base + 9 * count or payload[19] & ~3:
        raise ValueError('Invalid client report length or flags')
    if payload[29] not in (0, 1, 2, 3):
        raise ValueError('Invalid client group')
    if payload[19] & 1 and not int.from_bytes(payload[25:29], 'big'):
        raise ValueError('Cycle counter has no reported core clock')
    if payload[17] not in (1, 2, 3, 9, 13, 16, 17, 18, 19, 20) or \
            (payload[16] == 2) != (payload[17] in (19, 20)):
        raise ValueError('Unknown client mode')
    local_result = int.from_bytes(payload[44:48], 'big', signed=True) if base == 48 else None
    if payload[17] in (19, 20) and local_result != (-15206 if payload[17] == 19 else -15204):
        raise ValueError('Unexpected local Landmark rejection reason')
    points = []
    for offset in range(base, len(payload), 9):
        code = payload[offset]
        if code not in TRACE_NAMES:
            raise ValueError('Unknown client trace event')
        points.append(dict(event=TRACE_NAMES[code],
                           target_tick_ms=int.from_bytes(payload[offset+1:offset+5], 'big'),
                           target_cycle32=int.from_bytes(payload[offset+5:offset+9], 'big')))
    checks = int.from_bytes(payload[31:35], 'big')
    mtc = payload[17] in (9, 13, 16, 17, 18, 19, 20)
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
                local_landmark_result=local_result,
                points=points)


def trace_complete(report):
    """Check the expected ordered target events, not power-sample alignment."""
    if report['overflow'] or not report['passed']:
        return False
    names = [point['event'] for point in report['points']]
    if report['mode'] in (17,18):
        # The first connection aborts; the second is a full Standalone TLS.
        required_counts = {'time_ready': 2, 'authority_begin': 2,
            'authority_end': 2, 'landmark_import_begin': 1,
            'landmark_import_end': 1, 'connect_begin': 2,
            'connect_end': 1, 'cert_begin': 1, 'cert_end': 1,
            'merkle_begin': 1, 'merkle_end': 1,
            'cosign_begin': 1, 'cosign_end': 1,
            'checks_end': 1, 'application_end': 1, 'run_end': 1}
        if report['mode']==18:
            required_counts.update(cert_begin=2,mtc_parse_begin=2,mtc_parse_end=2,
                landmark_proof_begin=1,landmark_proof_end=1,
                local_free_begin=2,local_free_end=2)
        if report.get('mtc_signer_mask') != 3 or any(
                names.count(event) != count for event, count in required_counts.items()):
            return False
        if report['mode']==18:
            first_cert=names.index('cert_begin')
            second_cert=names.index('cert_begin',first_cert+1)
            first_release=names.index('local_free_end')
            second_ready=names.index('time_ready',names.index('time_ready')+1)
            return (names.index('landmark_import_end') < names.index('connect_begin') <
                    first_cert < names.index('landmark_proof_begin') <
                    names.index('landmark_proof_end') < first_release < second_ready <
                    names.index('connect_begin',names.index('connect_begin')+1) <
                    second_cert < names.index('cert_end') < names.index('connect_end') <
                    names.index('run_end'))
        return (names.index('landmark_import_end') < names.index('connect_begin') <
                names.index('time_ready', names.index('time_ready') + 1) <
                names.index('connect_begin', names.index('connect_begin') + 1) <
                names.index('cert_begin') < names.index('connect_end') <
                names.index('run_end'))
    if report['mode'] in (16, 19, 20) and report.get('mtc_signer_mask') != 3:
        return False
    if report['mode'] == 16 and (
            any(name.startswith('landmark_import_') or
                name.startswith('landmark_proof_') for name in names)):
        return False
    if report['mode'] in (19, 20) and any(
            name.startswith('landmark_proof_') for name in names):
        return False
    if report['mode'] in (19, 20) and report.get('local_landmark_result') != (
            -15206 if report['mode'] == 19 else -15204):
        return False
    required = ['time_ready', 'connect_begin', 'connect_end', 'checks_end',
                'application_end', 'run_end']
    if report['mode'] in (1, 2, 3):
        required += ['ca_load_begin', 'ca_load_end', 'cert_begin', 'cert_end']
    else:
        required += ['authority_begin', 'authority_end', 'cert_begin', 'cert_end',
                     'mtc_parse_begin', 'mtc_parse_end', 'peer_key_begin', 'peer_key_end']
        if report['mode'] in (9, 16, 19, 20):
            required += ['merkle_begin', 'merkle_end', 'cosign_begin', 'cosign_end']
        else:
            required += ['landmark_import_begin', 'landmark_import_end',
                         'landmark_proof_begin', 'landmark_proof_end']
    if report['mode'] in (19, 20):
        required += ['landmark_import_begin', 'landmark_import_end']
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
    if report['mode'] in (13, 19, 20) and not (positions['authority_end'] <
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


UART_DIAGNOSTICS = 20
UART_FAULT_REASONS = {0: 'none', 1: 'rx_start_failed', 2: 'rx_abort_failed',
                      3: 'rx_ring_overflow', 4: 'rx_rearm_failed',
                      5: 'hal_uart_error', 6: 'tx_failed'}


def parse_uart_diagnostics(payload):
    """Decode a bounded post-attempt snapshot, separate from TLS DATA."""
    if (len(payload), payload[16] if len(payload) > 16 else None) not in ((65, 1), (85, 2), (85, 3), (117, 4)):
        raise ValueError('Invalid UART diagnostics version/length')
    names = ('rx_fault', 'overflow_count', 'hal_error', 'framing_errors',
             'stale_frames', 'rx_high_water', 'rx_buffered', 'rx_capacity',
             'first_fault_reason', 'first_fault_tick_ms', 'rx_bytes', 'tx_bytes')
    report = dict(zip(names, (int.from_bytes(payload[i:i+4], 'big')
                             for i in range(17,65,4))))
    capacity=report['rx_capacity']
    if (report['rx_fault'] not in (0,1) or not capacity or capacity & (capacity-1) or
            report['rx_high_water'] >= capacity or report['rx_buffered'] >= capacity or
            report['first_fault_reason'] not in UART_FAULT_REASONS):
        raise ValueError('Invalid UART diagnostics values')
    if payload[16] in (2, 3, 4):
        report['tau_isr_cycles'] = int.from_bytes(payload[65:73], 'big')
        report['tau_isr_calls'] = int.from_bytes(payload[73:77], 'big')
        report['flash_acr'] = int.from_bytes(payload[77:81], 'big')
        report['scb_ccr'] = int.from_bytes(payload[81:85], 'big')
        report['tau_isr_window'] = ('connect_begin_to_connect_end' if payload[16] in (3, 4)
                                    else 'transport_session')
        if report['tau_isr_calls'] > report['rx_bytes'] + report['overflow_count']:
            raise ValueError('Invalid ISR callback count')
    if payload[16] == 4:
        report['irq_body_cycles'] = int.from_bytes(payload[85:93], 'big')
        report['irq_calls'] = int.from_bytes(payload[93:97], 'big')
        for name, offset in (('probe_base_cycles', 97), ('probe_inner_cycles', 101),
                             ('probe_total_cycles', 105), ('probe_entry_approx_cycles', 109),
                             ('nvic_overhead_cycles', 113)):
            report[name] = int.from_bytes(payload[offset:offset+4], 'big')
        report['nvic_overhead_scope'] = 'synthetic IRQ estimate including C prologue/epilogue'
    report.update(boot_id=payload[:8].hex(),session_id=payload[8:16].hex(),version=payload[16],
                  first_fault=UART_FAULT_REASONS[report['first_fault_reason']],
                  source='STM32 post-attempt snapshot; no reset persistence')
    return report
