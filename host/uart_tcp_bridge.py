#!/usr/bin/env python3
"""UART bridge v3 with exclusive serial access and optional attempt control.

The v3 UART frame format carries a post-run client report. Structured bridge
events preserve that self-report; server events are not STM32 verdicts or
measurements of target compute time/energy.
"""
import argparse
from contextlib import nullcontext
from datetime import datetime, timezone
import fcntl
import ipaddress
import json
import math
from pathlib import Path
import secrets
import select
import socket
import sys
import termios
import time
from session_control import SessionControl
from evidence import Evidence, stamp
from uart_frames import HELLO, TIME, ACK, DATA, REPORT, RETRY_INTENT, RETRY_ACK, Decoder, encode, parse_report
from uart_frames import UART_DIAGNOSTICS, parse_uart_diagnostics
from client_metrics import METRICS, parse_metrics
import campaign_protocol as cp
from runtime_control import (READY, SELECT, SELECT_ACK, VERSION, RuntimeControl,
                             SYNC_PROBE, SYNC_PROBE_ACK, SYNC_CAPABILITY,
                             BAUD_REQUEST, BAUD_ACK, BAUD_CONFIRM, BAUD_CONFIRM_ACK,
                             BOOTSTRAP_BAUD, SWEEP_BAUDS)


def event(name, **fields):
    print('BRIDGE_EVENT ' + json.dumps({
        'event': name, 'utc': datetime.now(timezone.utc).isoformat(),
        'monotonic': time.monotonic(), **stamp(), **fields}), flush=True)


def valid_retry_intent(payload, boot, session, attempt_id, controlled, state):
    return (len(payload) == 17 and payload[-1] in (1,2) and
            boot is not None and session is not None and
            payload[:8] == boot and payload[8:16] == session and
            attempt_id is not None and controlled and
            state in ('ACTIVE', 'WAIT_BOOT'))


def run_port(args, serial, evidence):
    target_baud = args.baud
    runtime_baud = bool(getattr(args, 'runtime_control', None))
    if runtime_baud and target_baud not in SWEEP_BAUDS:
        raise ValueError('Unsupported runtime baud; choose 115200, 230400, 460800 or 921600')
    ser = serial.Serial(port=None, baudrate=BOOTSTRAP_BAUD if runtime_baud else target_baud, timeout=0.001,
        write_timeout=2, bytesize=serial.EIGHTBITS, parity=serial.PARITY_NONE,
        stopbits=serial.STOPBITS_ONE, xonxoff=False, rtscts=False, dsrdtr=False,
        exclusive=True)
    ser.dtr = ser.rts = False
    ser.port = args.port
    control = SessionControl(args.session_gate) if args.session_gate else None
    runtime_path = getattr(args, 'runtime_control', None)
    runtime = RuntimeControl(runtime_path) if runtime_path else None
    runtime_nonce = selection = None
    selection_confirmed = False
    pending_probe = None
    campaign_request = campaign_state = pending_go = None
    next_index = 0
    tcp = None
    boot = session = time_packet = None
    attempt_id = None
    state = 'WAIT_BOOT'
    decoder = Decoder()
    queued = bytearray()
    next_connect = 0.0
    server_warning = False
    uplink = downlink = 0
    ack_deadline = None
    retry_intent = False
    observed_errors = 0
    uart_rx_bytes = uart_rx_frames = 0
    next_uart_status = time.monotonic()
    baud_payload = None
    baud_started = None
    baud_confirmed = False
    undecodable_since = None

    def context():
        return dict(attempt_id=attempt_id, boot_id=boot.hex() if boot else None,
                    session_id=session.hex() if session else None)

    def close_tcp(reason):
        nonlocal tcp
        if tcp is not None:
            try:
                tcp.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            tcp.close()
            tcp = None
            event('closed', reason=reason, attempt_id=attempt_id,
                  boot_id=boot.hex() if boot else None,
                  session_id=session.hex() if session else None,
                  tls_bytes_up=uplink, tls_bytes_down=downlink)
            print(f'SESSION CLOSED: {reason}; TLS bytes up={uplink}, down={downlink}', flush=True)
        queued.clear()

    def send_frame(kind, payload):
        packet = encode(kind, payload)
        begin = stamp()
        evidence.data('uart_tx_requested', packet, begin, begin, **context())
        try:
            count = ser.write(packet)
        except OSError as exc:
            evidence.record('uart_write_error', reason=str(exc), bytes_written=None,
                            **stamp(), **context())
            raise
        end = stamp()
        evidence.data('uart_tx', packet[:count], begin, end, **context())
        evidence.record('frame_tx', kind=kind, payload_hex=payload.hex(),
                        complete=count == len(packet), **end, **context())
        if count != len(packet):
            raise OSError('Incomplete UART frame write')

    def write_uplink():
        nonlocal uplink
        try:
            begin = stamp()
            count = tcp.send(queued)
            end = stamp()
        except BlockingIOError:
            return
        if count == 0:
            raise ConnectionError('TCP write returned zero')
        evidence.data('tcp_tx', bytes(queued[:count]), begin, end, **context())
        del queued[:count]
        uplink += count

    def drain_uplink():
        # Control frames can share one UART read with the last TLS alert. Do not
        # discard queued TLS bytes when NEXT/DONE closes the completed socket.
        deadline = time.monotonic() + 1
        while tcp is not None and queued:
            if time.monotonic() >= deadline:
                raise ConnectionError('Timed out draining final TLS bytes before campaign transition')
            _, writable, _ = select.select([], [tcp], [], 0.05)
            if writable:
                write_uplink()

    def fail_runtime_baud(reason):
        nonlocal decoder, baud_started, baud_payload, baud_confirmed
        nonlocal undecodable_since, runtime_nonce, selection, selection_confirmed
        nonlocal campaign_request, campaign_state, pending_go, state, attempt_id
        nonlocal observed_errors
        failed_attempt = attempt_id
        close_tcp(reason)
        ser.baudrate = BOOTSTRAP_BAUD
        decoder = Decoder()
        observed_errors = 0
        baud_started = baud_payload = runtime_nonce = selection = None
        campaign_request = campaign_state = pending_go = None
        baud_confirmed = selection_confirmed = False
        undecodable_since = None
        state = 'BAUD_RECOVERY'
        event('runtime_baud_error', reason=reason, requested_baud=target_baud,
              restored_baud=BOOTSTRAP_BAUD, attempt_id=failed_attempt)
        if failed_attempt is not None:
            event('attempt_error', attempt_id=failed_attempt, reason=reason)
        attempt_id = None

    with ser:
        # pyserial's advisory lock excludes cooperating clients. Kernel
        # exclusivity additionally rejects ordinary competing opens on macOS.
        if hasattr(termios, 'TIOCEXCL'):
            fcntl.ioctl(ser.fileno(), termios.TIOCEXCL)
        event('ready', port=args.port, controlled=control is not None)
        print(f'BRIDGE v3 READY on {args.port}.', flush=True)
        try:
            while True:
                if baud_started is not None and time.monotonic()-baud_started > 7:
                    fail_runtime_baud('Baud confirmation timed out')
                begin = stamp()
                data = ser.read(min(max(ser.in_waiting, 1), 4096))
                end = stamp()
                evidence.data('uart_rx', data, begin, end, **context())
                uart_rx_bytes += len(data)
                decoded = decoder.feed(data)
                if baud_confirmed and data:
                    if decoded:
                        undecodable_since = None
                    elif undecodable_since is None:
                        undecodable_since = time.monotonic()
                if undecodable_since is not None and time.monotonic()-undecodable_since > 2.5:
                    fail_runtime_baud('Unparseable UART traffic at negotiated baud; possible board reset')
                    continue
                for kind, payload in decoded:
                    uart_rx_frames += 1
                    evidence.record('frame_rx', kind=kind, payload_hex=payload.hex(),
                                    **end, **context())
                    if kind == READY:
                        if (runtime is None or len(payload) != 12 or payload[8] != VERSION or
                                payload[11] not in (0, 1)):
                            event('runtime_rejected', reason='Unexpected runtime READY', **context())
                            continue
                        if state == 'BAUD_RECOVERY':
                            continue
                        if payload[:8] != runtime_nonce:
                            close_tcp('runtime reset announcement')
                            runtime_nonce, selection = payload[:8], None
                            baud_started = baud_payload = None
                            baud_confirmed = False
                            undecodable_since = None
                            pending_probe = None
                            campaign_request = campaign_state = pending_go = None
                            next_index = 0
                            selection_confirmed = False
                            boot = session = time_packet = None
                            attempt_id = ack_deadline = None
                            retry_intent = False
                            uplink = downlink = 0
                            if target_baud != BOOTSTRAP_BAUD:
                                baud_payload = runtime_nonce + target_baud.to_bytes(4, 'big')
                                baud_started = time.monotonic()
                                state = 'WAIT_BAUD_ACK'
                                send_frame(BAUD_REQUEST, baud_payload)
                                event('runtime_baud_requested', ready_id=runtime_nonce.hex(),
                                      requested_baud=target_baud)
                            else:
                                state = 'WAIT_SELECTION'
                                event('runtime_ready', ready_id=runtime_nonce.hex(),
                                      capabilities=int.from_bytes(payload[9:11], 'big'),
                                      energy_marker=bool(payload[11]), uart_baud=BOOTSTRAP_BAUD)
                        elif state == 'WAIT_BAUD_READY' and baud_payload is not None:
                            baud_started = None
                            baud_confirmed = True
                            state = 'WAIT_SELECTION'
                            event('runtime_ready', ready_id=runtime_nonce.hex(),
                                  capabilities=int.from_bytes(payload[9:11], 'big'),
                                  energy_marker=bool(payload[11]), uart_baud=target_baud)
                    elif kind == BAUD_ACK:
                        if state != 'WAIT_BAUD_ACK' or payload != baud_payload:
                            event('runtime_rejected', reason='Unmatched baud ACK', **context())
                            continue
                        ser.baudrate = target_baud
                        decoder = Decoder()
                        state = 'WAIT_BAUD_CONFIRM'
                        event('runtime_baud_ack', ready_id=runtime_nonce.hex(), uart_baud=target_baud)
                    elif kind == BAUD_CONFIRM:
                        if state not in ('WAIT_BAUD_CONFIRM', 'WAIT_BAUD_READY') or payload != baud_payload:
                            event('runtime_rejected', reason='Unmatched baud confirmation', **context())
                            continue
                        send_frame(BAUD_CONFIRM_ACK, baud_payload)
                        state = 'WAIT_BAUD_READY'
                        event('runtime_baud_confirmed', ready_id=runtime_nonce.hex(), uart_baud=target_baud)
                    elif kind == cp.ACK:
                        if (campaign_request is None or state != 'WAIT_CAMPAIGN_ACK' or
                                payload != bytes.fromhex(campaign_request['payload'])):
                            event('campaign_rejected', reason='Unmatched campaign ACK')
                            continue
                        campaign_state = campaign_request['campaign']
                        next_index = 0
                        state = 'WAIT_CAMPAIGN_NEXT'
                        event('campaign_ack', campaign_id=campaign_state['campaign_id'],
                              ready_id=runtime_nonce.hex())
                    elif kind == cp.NEXT:
                        if campaign_state is None or payload != cp.next_payload(
                                campaign_state['campaign_id'], next_index, campaign_state['warmups']):
                            event('campaign_rejected', reason='Unmatched campaign NEXT')
                            continue
                        if state not in ('WAIT_CAMPAIGN_GO', 'WAIT_CAMPAIGN_GO_ACK'):
                            drain_uplink()
                            close_tcp('campaign attempt completed')
                            boot = session = time_packet = None
                            attempt_id = ack_deadline = None
                            selection_confirmed = False
                            uplink = downlink = 0
                            state = 'WAIT_CAMPAIGN_GO'
                            event('campaign_next', campaign_id=campaign_state['campaign_id'], index=next_index,
                                  phase='warmup' if next_index < campaign_state['warmups'] else 'measured')
                    elif kind == cp.GO_ACK:
                        if (pending_go is None or state != 'WAIT_CAMPAIGN_GO_ACK' or
                                payload != bytes.fromhex(pending_go['payload'])):
                            event('campaign_rejected', reason='Unmatched campaign GO ACK')
                            continue
                        selection_confirmed = True
                        state = 'WAIT_BOOT'
                        event('runtime_selected', ready_id=runtime_nonce.hex(),
                              choice=campaign_state['choice'], attempt_id=pending_go['attempt_id'],
                              hardware_trigger=False, campaign_id=campaign_state['campaign_id'], index=next_index)
                    elif kind == cp.RESULT:
                        try:
                            row = cp.parse_result(payload)
                            if (campaign_state is None or pending_go is None or
                                    row['campaign_id'] != campaign_state['campaign_id'] or
                                    row['index'] != next_index or row['scenario_choice'] != campaign_state['choice'] or
                                    row['phase'] != ('warmup' if next_index < campaign_state['warmups'] else 'measured')):
                                raise ValueError('Campaign result association mismatch')
                            event('campaign_result', attempt_id=pending_go['attempt_id'], result=row)
                            next_index += 1
                            pending_go = None
                        except ValueError as exc:
                            event('campaign_rejected', reason=str(exc))
                    elif kind == cp.DONE:
                        try:
                            done = cp.parse_done(payload)
                            if campaign_state is None or done['campaign_id'] != campaign_state['campaign_id']:
                                raise ValueError('Campaign DONE association mismatch')
                            drain_uplink()
                            close_tcp('campaign DONE')
                            state = 'WAIT_SELECTION'
                            event('campaign_done', summary=done)
                        except ValueError as exc:
                            event('campaign_rejected', reason=str(exc))
                    elif kind == cp.REJECT:
                        if len(payload) == 9:
                            event('campaign_rejected', campaign_id=payload[:8].hex(), reason_code=payload[8])
                    elif kind == SELECT_ACK:
                        if (runtime is None or state != 'WAIT_SELECT_ACK' or selection is None or
                                payload != (runtime_nonce + bytes((VERSION, selection['choice'])) +
                                            (b'\x01' if selection.get('hardware_trigger') else b''))):
                            event('runtime_rejected', reason='Unmatched selection ACK', **context())
                            continue
                        selection_confirmed = True
                        state = 'WAIT_BOOT'
                        event('runtime_selected', ready_id=runtime_nonce.hex(),
                              choice=selection['choice'], attempt_id=selection['attempt_id'],
                              hardware_trigger=selection.get('hardware_trigger', False))
                    elif kind == SYNC_PROBE_ACK:
                        calibration = bool(pending_probe and pending_probe.get('calibration'))
                        version = 2 if calibration else VERSION
                        if (pending_probe is None or state != 'WAIT_SELECTION' or
                                len(payload) not in ((122,) if calibration else (9,21)) or
                                payload[:9] != runtime_nonce + bytes((version,)) or
                                (calibration and payload[13] != 12)):
                            event('runtime_rejected', reason='Unmatched synchronization probe ACK')
                            continue
                        event('runtime_probe_ack', ready_id=runtime_nonce.hex(),
                              attempt_id=pending_probe['attempt_id'],
                              calibration=(dict(core_clock_hz=int.from_bytes(payload[9:13],'big'),
                                  edges=[dict(level=payload[14+i*9],
                                      target_tick_ms=int.from_bytes(payload[15+i*9:19+i*9],'big'),
                                      target_cycle32=int.from_bytes(payload[19+i*9:23+i*9],'big'))
                                      for i in range(12)]) if calibration else None),
                              anchor=(dict(target_tick_ms=int.from_bytes(payload[9:13],'big'),
                                           target_cycle32=int.from_bytes(payload[13:17],'big'),
                                           core_clock_hz=int.from_bytes(payload[17:21],'big'))
                                      if len(payload)==21 else None))
                        pending_probe = None
                    elif kind == RETRY_INTENT:
                        if valid_retry_intent(payload, boot, session, attempt_id,
                                              control is not None, state):
                            event('retry_intent', attempt_id=attempt_id,
                                  boot_id=boot.hex(), session_id=session.hex(),
                                  reason=('pinned_a2_coverage' if payload[-1]==2 else
                                          'trust_anchor_selection_mismatch'))
                            # The client has abandoned this TLS connection. Stop
                            # forwarding its remaining server ciphertext before
                            # it starts a fresh UART time/bootstrap session.
                            close_tcp('MTC retry intent')
                            state = 'WAIT_BOOT'
                            send_frame(RETRY_ACK, boot + session)
                            retry_intent = True
                            event('retry_ack_sent', attempt_id=attempt_id,
                                  boot_id=boot.hex(), session_id=session.hex())
                        else:
                            event('retry_intent_rejected', attempt_id=attempt_id)
                    elif kind == HELLO and len(payload) == 8:
                        if runtime is not None and not selection_confirmed:
                            event('runtime_rejected', reason='TLS boot before selection ACK')
                            continue
                        if payload != boot:
                            retry_rearmed = bool(retry_intent and control and boot is not None and
                                attempt_id and control.rearm_retry(boot.hex(), payload.hex()))
                            retry_intent = False
                            close_tcp('new STM32 boot')
                            if retry_rearmed:
                                event('retry_rearmed', attempt_id=attempt_id,
                                      previous_boot_id=boot.hex(), next_boot_id=payload.hex())
                            boot, session = payload, secrets.token_bytes(8)
                            attempt_id = None
                            state = 'WAIT_SERVER'
                            time_packet = None
                            ack_deadline = None
                            next_connect = 0.0
                            server_warning = False
                            uplink = downlink = 0
                            event('boot', boot_id=boot.hex(), state=state)
                            print(f'BOOT {boot.hex()}: waiting for server/host permission.', flush=True)
                        elif state == 'WAIT_ACK' and time_packet is not None:
                            send_frame(TIME, time_packet)
                    elif kind == ACK and len(payload) == 16:
                        if state == 'WAIT_ACK' and payload == boot + session:
                            state = 'ACTIVE'
                            event('active', attempt_id=attempt_id, boot_id=boot.hex(),
                                  session_id=session.hex())
                            print(f'TIME CONFIRMED; session={session.hex()}; TLS active.', flush=True)
                    elif kind == DATA and len(payload) > 8:
                        if state == 'ACTIVE' and payload[:8] == session:
                            queued.extend(payload[8:])
                            if len(queued) > 131072:
                                close_tcp('TCP uplink queue exceeded bound')
                                state = 'WAIT_BOOT'
                    elif kind == UART_DIAGNOSTICS:
                        try:
                            diagnostic = parse_uart_diagnostics(payload)
                            if (attempt_id is None or boot is None or session is None or
                                    diagnostic['boot_id'] != boot.hex() or
                                    diagnostic['session_id'] != session.hex() or
                                    state not in ('ACTIVE', 'WAIT_BOOT')):
                                raise ValueError('UART diagnostics session mismatch')
                            event('client_uart_diagnostics', attempt_id=attempt_id, report=diagnostic)
                        except ValueError as exc:
                            event('client_uart_diagnostics_rejected', reason=str(exc), **context())
                    elif kind == METRICS:
                        try:
                            fragment = parse_metrics(payload)
                            if (attempt_id is None or boot is None or session is None or
                                    fragment['boot_id'] != boot.hex() or fragment['session_id'] != session.hex() or
                                    state not in ('ACTIVE', 'WAIT_BOOT')):
                                raise ValueError('Detailed metric session mismatch')
                            event('client_metrics', attempt_id=attempt_id, fragment=fragment)
                        except ValueError as exc:
                            event('client_metrics_rejected', reason=str(exc), **context())
                    elif kind == REPORT:
                        try:
                            report = parse_report(payload)
                        except ValueError as exc:
                            event('client_report_rejected', reason=str(exc), **context())
                        else:
                            if (attempt_id is None or boot is None or session is None or
                                report['boot_id'] != boot.hex() or
                                report['session_id'] != session.hex() or
                                state not in ('ACTIVE', 'WAIT_BOOT')):
                                event('client_report_rejected', reason='Session mismatch', **context())
                            else:
                                event('client_report', attempt_id=attempt_id, report=report)
                if decoder.errors != observed_errors:
                    observed_errors = decoder.errors
                    event('framing_errors', count=observed_errors, attempt_id=attempt_id)
                    evidence.record('framing_errors', count=observed_errors, **stamp(), **context())

                if runtime is not None and time.monotonic() >= next_uart_status:
                    next_uart_status = time.monotonic() + 2
                    event('uart_status', port=args.port, rx_bytes=uart_rx_bytes,
                          rx_frames=uart_rx_frames, framing_errors=observed_errors,
                          runtime_state=state, **context())

                if runtime is not None and state == 'WAIT_SELECTION':
                    command = runtime.take_campaign_command(runtime_nonce.hex())
                    if command is not None:
                        campaign_request = command
                        send_frame(cp.START, bytes.fromhex(command['payload']))
                        state = 'WAIT_CAMPAIGN_ACK'
                        continue
                    selection = runtime.take_selection(runtime_nonce.hex())
                    if selection is not None:
                        if selection.get('command') == 'sync_probe':
                            pending_probe = selection
                            send_frame(SYNC_PROBE, runtime_nonce + bytes((2 if selection.get('calibration') else VERSION,)))
                        else:
                            pending_probe = None
                            send_frame(SELECT, runtime_nonce + bytes((VERSION, selection['choice'])) +
                                       (b'\x01' if selection.get('hardware_trigger') else b''))
                            state = 'WAIT_SELECT_ACK'
                            event('runtime_selection_sent', ready_id=runtime_nonce.hex(),
                                  choice=selection['choice'], attempt_id=selection['attempt_id'])

                if runtime is not None and state == 'WAIT_CAMPAIGN_GO':
                    command = runtime.take_campaign_command(runtime_nonce.hex(), campaign_state['campaign_id'], next_index)
                    if command is not None:
                        pending_go = command
                        send_frame(cp.GO, bytes.fromhex(command['payload']))
                        state = 'WAIT_CAMPAIGN_GO_ACK'

                if state == 'WAIT_SERVER' and time.monotonic() >= next_connect:
                    next_connect = time.monotonic() + 1
                    claim = control.claim(boot.hex()) if control else nullcontext({})
                    with claim as permission:
                        if permission is not None:
                            attempt_id = permission.get('attempt_id')
                            try:
                                connect_begin = stamp()
                                tcp = socket.create_connection((args.host, args.tcp_port), timeout=0.5)
                                tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                                tcp.setblocking(False)
                                evidence.record('tcp_connected', begin=connect_begin, end=stamp(),
                                                local=tcp.getsockname(), remote=tcp.getpeername(), **context())
                            except OSError as exc:
                                tcp = None
                                if not server_warning:
                                    print(f'WAIT SERVER: {exc}', flush=True)
                                    server_warning = True
                                if control:
                                    event('attempt_error', attempt_id=attempt_id,
                                          reason='TCP connect failed: ' + str(exc))
                                    state = 'WAIT_BOOT'
                            else:
                                if control and time.monotonic() >= permission['deadline_monotonic']:
                                    close_tcp('permission expired during connect')
                                    state = 'WAIT_BOOT'
                                    event('attempt_error', attempt_id=attempt_id,
                                          reason='Permission expired during connect')
                                else:
                                    epoch = int(time.time())
                                    if not 1767225600 <= epoch <= 2147480000:
                                        raise ValueError('Mac UTC date outside lab supported interval')
                                    time_packet = boot + epoch.to_bytes(4, 'big') + session
                                    state = 'WAIT_ACK'
                                    ack_deadline = time.monotonic() + args.bootstrap_timeout
                                    event('permission_consumed', attempt_id=attempt_id,
                                          boot_id=boot.hex(), session_id=session.hex())
                                    send_frame(TIME, time_packet)
                                    event('time_sent', attempt_id=attempt_id, epoch=epoch,
                                          boot_id=boot.hex(), session_id=session.hex())
                                    print(f'TIME SENT {epoch} UTC; waiting for matching ACK.', flush=True)
                if state == 'WAIT_ACK' and time.monotonic() >= ack_deadline:
                    close_tcp('time acknowledgement timeout')
                    state = 'WAIT_BOOT'
                    event('attempt_error', attempt_id=attempt_id,
                          reason='No matching time ACK before bootstrap timeout')

                if tcp is not None:
                    try:
                        readable, writable, _ = select.select([tcp], [tcp] if queued else [], [], 0)
                        if writable:
                            write_uplink()
                        if readable:
                            try:
                                begin = stamp()
                                incoming = tcp.recv(4096)
                                end = stamp()
                            except BlockingIOError:
                                incoming = None
                            if incoming is not None:
                                evidence.data('tcp_rx', incoming, begin, end, **context())
                            if incoming == b'':
                                close_tcp('server closed; waiting for next STM32 boot')
                                state = 'WAIT_BOOT'
                            elif incoming is not None:
                                if state != 'ACTIVE':
                                    raise ConnectionError('Server sent bytes before time ACK')
                                for offset in range(0, len(incoming), 512):
                                    block = incoming[offset:offset + 512]
                                    send_frame(DATA, session + block)
                                    downlink += len(block)
                    except OSError as exc:
                        close_tcp(str(exc))
                        state = 'WAIT_BOOT'
                        event('attempt_error', attempt_id=attempt_id, reason=str(exc))
        finally:
            close_tcp('bridge stopping or serial device disconnected')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--port', default='/dev/cu.usbmodem103')
    ap.add_argument('--baud', type=int, default=115200)
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--tcp-port', type=int, default=4443)
    ap.add_argument('--session-gate', type=Path,
                    help='attempt-bound control record managed by the menu')
    ap.add_argument('--runtime-control', type=Path,
                    help='optional reset-bound selection IPC for the measurement menu')
    ap.add_argument('--bootstrap-timeout', type=float, default=30)
    ap.add_argument('--list-ports', action='store_true')
    ap.add_argument('--evidence-dir', type=Path, required=False,
                    help='new private directory for raw UART/TCP bytes and timestamps')
    args = ap.parse_args()
    if (args.baud <= 0 or (args.runtime_control and args.baud not in SWEEP_BAUDS) or
            not math.isfinite(args.bootstrap_timeout) or
            args.bootstrap_timeout <= 0 or not 1 <= args.tcp_port <= 65535):
        ap.error('Invalid baud, bootstrap timeout or TCP port')
    try:
        import serial
        from serial.tools import list_ports
    except ImportError:
        ap.error('Activate a Python environment containing pyserial')
    if args.list_ports:
        for port in list_ports.comports():
            print(f'{port.device}\t{port.description}\t{port.hwid}')
        return
    try:
        if not ipaddress.ip_address(args.host).is_loopback:
            ap.error('--host must be a numeric loopback address')
    except ValueError:
        ap.error('--host must be a numeric loopback address')
    import signal
    def terminate(signum, frame):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, terminate)
    directory = args.evidence_dir or (Path(__file__).resolve().parents[1] /
        'artifacts' / 'uart' / str(time.time_ns()))
    evidence = Evidence(directory)
    print('Raw UART/TCP evidence: ' + str(directory), flush=True)
    try:
        while True:
            try:
                run_port(args, serial, evidence)
            except (OSError, serial.SerialException) as exc:
                evidence.record('serial_error', reason=str(exc), **stamp())
                event('serial_error', reason=str(exc), port=args.port)
                print(f'WAIT SERIAL: {exc}; retry in one second.', flush=True)
                time.sleep(1)
    finally:
        evidence.close()


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('\nBridge stopped.')
    except ValueError as exc:
        print('ERROR:', exc, file=sys.stderr)
        raise SystemExit(1)
