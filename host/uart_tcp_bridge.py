#!/usr/bin/env python3
"""UART bridge v3 with exclusive serial access and optional attempt control.

The UART wire format is unchanged. Structured host events are evidence, not
STM32 acceptance verdicts or measurements of target compute time/energy.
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
from uart_frames import HELLO, TIME, ACK, DATA, Decoder, encode


def event(name, **fields):
    print('BRIDGE_EVENT ' + json.dumps({
        'event': name, 'utc': datetime.now(timezone.utc).isoformat(),
        'monotonic': time.monotonic(), **fields}), flush=True)


def run_port(args, serial):
    ser = serial.Serial(port=None, baudrate=args.baud, timeout=0.02,
        write_timeout=2, bytesize=serial.EIGHTBITS, parity=serial.PARITY_NONE,
        stopbits=serial.STOPBITS_ONE, xonxoff=False, rtscts=False, dsrdtr=False,
        exclusive=True)
    ser.dtr = ser.rts = False
    ser.port = args.port
    control = SessionControl(args.session_gate) if args.session_gate else None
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
    observed_errors = 0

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
        if ser.write(packet) != len(packet):
            raise OSError('Incomplete UART frame write')

    with ser:
        # pyserial's advisory lock excludes cooperating clients. Kernel
        # exclusivity additionally rejects ordinary competing opens on macOS.
        if hasattr(termios, 'TIOCEXCL'):
            fcntl.ioctl(ser.fileno(), termios.TIOCEXCL)
        event('ready', port=args.port, controlled=control is not None)
        print(f'BRIDGE v3 READY on {args.port}.', flush=True)
        try:
            while True:
                data = ser.read(min(max(ser.in_waiting, 1), 4096))
                for kind, payload in decoder.feed(data):
                    if kind == HELLO and len(payload) == 8:
                        if payload != boot:
                            close_tcp('new STM32 boot')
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
                if decoder.errors != observed_errors:
                    observed_errors = decoder.errors
                    event('framing_errors', count=observed_errors, attempt_id=attempt_id)

                if state == 'WAIT_SERVER' and time.monotonic() >= next_connect:
                    next_connect = time.monotonic() + 1
                    claim = control.claim(boot.hex()) if control else nullcontext({})
                    with claim as permission:
                        if permission is not None:
                            attempt_id = permission.get('attempt_id')
                            try:
                                tcp = socket.create_connection((args.host, args.tcp_port), timeout=0.5)
                                tcp.setblocking(False)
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
                            try:
                                count = tcp.send(queued)
                            except BlockingIOError:
                                count = None
                            if count == 0:
                                raise ConnectionError('TCP write returned zero')
                            if count is not None:
                                del queued[:count]
                                uplink += count
                        if readable:
                            try:
                                incoming = tcp.recv(4096)
                            except BlockingIOError:
                                incoming = None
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
    ap.add_argument('--bootstrap-timeout', type=float, default=30)
    ap.add_argument('--list-ports', action='store_true')
    args = ap.parse_args()
    if (args.baud <= 0 or not math.isfinite(args.bootstrap_timeout) or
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
    while True:
        try:
            run_port(args, serial)
        except (OSError, serial.SerialException) as exc:
            event('serial_error', reason=str(exc), port=args.port)
            print(f'WAIT SERIAL: {exc}; retry in one second.', flush=True)
            time.sleep(1)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('\nBridge stopped.')
    except ValueError as exc:
        print('ERROR:', exc, file=sys.stderr)
        raise SystemExit(1)
