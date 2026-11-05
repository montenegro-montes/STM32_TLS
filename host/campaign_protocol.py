"""Bounded campaign control inside the existing v3 CRC-framed UART transport."""
import struct
import re

START, ACK, NEXT, GO, RESULT, DONE, REJECT, GO_ACK = range(11, 19)
CAPABILITY = 0x4000
REQUEST = struct.Struct('!8sB8sBHHIB')
REQUEST_V2 = struct.Struct('!8sB8sBHHIBB')
SIGNATURE_CAPABILITY = 0x0800
ROW = struct.Struct('!8sHBBBBiiIIIB')
SUMMARY = struct.Struct('!8sBHHHHHHi')


def request(ready_id, campaign_id, choice, warmups, handshakes, timeout_ms, marker, signature=None):
    if (type(choice) is not int or choice not in range(1, 19) or
            type(warmups) is not int or not 0 <= warmups <= 32 or
            type(handshakes) is not int or handshakes < 1 or warmups + handshakes > 128 or
            type(timeout_ms) is not int or not 1000 <= timeout_ms <= 300000 or type(marker) is not bool):
        raise ValueError('Invalid campaign parameters (warmups <=32, total <=128, timeout 1..300 s)')
    if any(not isinstance(value,str) or not re.fullmatch(r'[0-9a-fA-F]{16}',value)
           for value in (ready_id,campaign_id)):
        raise ValueError('READY and campaign IDs must have exactly 16 hexadecimal characters')
    nonce, identity = bytes.fromhex(ready_id), bytes.fromhex(campaign_id)
    if len(nonce) != 8 or len(identity) != 8:
        raise ValueError('READY and campaign IDs must have exactly 16 hexadecimal characters')
    if signature is not None and (type(signature) is not int or signature not in (0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 16)):
        raise ValueError('Invalid signature profile')
    if signature is not None:
        return REQUEST_V2.pack(nonce, 2, identity, choice, warmups, handshakes, timeout_ms, marker, signature)
    return REQUEST.pack(nonce, 1, identity, choice, warmups, handshakes, timeout_ms, marker)


def next_payload(campaign_id, index, warmups):
    return bytes.fromhex(campaign_id) + struct.pack('!HB', index, index >= warmups)


def parse_result(payload):
    if len(payload) != ROW.size:
        raise ValueError('Invalid campaign result length')
    cid, index, phase, choice, passed, connected, result, error, ms, cycles, hz, flags = ROW.unpack(payload)
    if phase not in (0, 1) or passed not in (0, 1) or connected not in (0, 1) or choice not in range(1, 19) or flags & ~7:
        raise ValueError('Invalid campaign result fields')
    if bool(passed) != (result == 0) or (connected and flags & 3 != 3):
        raise ValueError('Inconsistent campaign verdict or handshake timing')
    if (flags & 2 and not flags & 1) or (flags & 4 and (flags & 3 != 3 or not hz)):
        raise ValueError('Invalid campaign timing flags')
    return dict(campaign_id=cid.hex(), index=index, phase='measured' if phase else 'warmup',
                scenario_choice=choice, scenario_passed=bool(passed), handshake_success=bool(connected),
                result=result, ssl_error=error, duration_ms=ms if flags & 3 == 3 else None,
                duration_cycles=cycles if flags & 4 else None, core_clock_hz=hz,
                duration_cycle_estimate_ms=cycles * 1000 / hz if flags & 4 else None,
                timing_scope='MCU connect loop, including WANT_READ/WANT_WRITE, UART waits and interrupts; excludes setup/application/cleanup',
                timing_unit='ms', timing_source='HAL tick; optional DWT cycle estimate',
                self_reported=True)


def parse_done(payload):
    if len(payload) != SUMMARY.size:
        raise ValueError('Invalid campaign DONE length')
    cid, status, completed, warmups, measured, passed, failed, connected, error = SUMMARY.unpack(payload)
    if status not in (0, 1, 2) or completed != warmups + measured or measured != passed + failed or connected > measured:
        raise ValueError('Invalid campaign DONE counters')
    if (status == 0 and (failed or error)) or (status == 1 and error) or (status == 2 and not error):
        raise ValueError('Inconsistent campaign DONE status')
    return dict(campaign_id=cid.hex(), status=('complete', 'complete-with-errors', 'aborted')[status],
                completed=completed, warmups_completed=warmups, measured_completed=measured,
                measured_scenario_passed=passed, measured_scenario_failed=failed,
                measured_handshakes_accepted=connected, error=error)
