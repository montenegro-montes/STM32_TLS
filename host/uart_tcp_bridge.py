#!/usr/bin/env python3
"""Persistent framed UART bridge v3. Requires matching v3 firmware + pyserial.
A new board boot closes the previous TCP session and starts a fresh handshake.
"""
import argparse
import ipaddress
import secrets
import select
import socket
import sys
import time
from uart_frames import HELLO, TIME, ACK, DATA, Decoder, encode


def run_port(args, serial):
    ser = serial.Serial(port=None, baudrate=args.baud, timeout=0.02,
        write_timeout=2, bytesize=serial.EIGHTBITS, parity=serial.PARITY_NONE,
        stopbits=serial.STOPBITS_ONE, xonxoff=False, rtscts=False, dsrdtr=False)
    ser.dtr = ser.rts = False
    ser.port = args.port
    tcp = None
    boot = session = time_packet = None
    state = 'WAIT_BOOT'
    decoder = Decoder()
    queued = bytearray()
    next_connect = 0.0
    server_warning = False
    uplink = downlink = 0

    def close_tcp(reason):
        nonlocal tcp, queued
        if tcp is not None:
            try: tcp.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            tcp.close()
            tcp = None
            print(f'SESSION CLOSED: {reason}; TLS bytes up={uplink}, down={downlink}', flush=True)
        queued.clear()

    def send_frame(kind, payload):
        packet = encode(kind, payload)
        if ser.write(packet) != len(packet):
            raise OSError('Incomplete UART frame write')

    with ser:
        print(f'BRIDGE v3 READY on {args.port}. Start or reset STM32 at any time.', flush=True)
        try:
            while True:
                # One reader owns the decoder; no threads from an old session survive.
                data = ser.read(min(max(ser.in_waiting, 1), 4096))
                for kind, payload in decoder.feed(data):
                    if kind == HELLO and len(payload) == 8:
                        if payload != boot:
                            close_tcp('new STM32 boot')
                            boot, session = payload, secrets.token_bytes(8)
                            state = 'WAIT_SERVER'
                            time_packet = None
                            next_connect = 0.0
                            server_warning = False
                            uplink = downlink = 0
                            print(f'BOOT {boot.hex()}: waiting for local TLS server.', flush=True)
                        elif state == 'WAIT_ACK' and time_packet is not None:
                            # Same bootstrap repeated: resend the same transaction.
                            send_frame(TIME, time_packet)
                    elif kind == ACK and len(payload) == 16:
                        if (state == 'WAIT_ACK' and payload == boot + session):
                            state = 'ACTIVE'
                            print(f'TIME CONFIRMED; session={session.hex()}; TLS active.', flush=True)
                    elif kind == DATA and len(payload) > 8:
                        if state == 'ACTIVE' and payload[:8] == session:
                            queued.extend(payload[8:])
                            if len(queued) > 131072:
                                close_tcp('TCP uplink queue exceeded bound')
                                state = 'WAIT_BOOT'
                                print('Reset STM32 to start a new session.', flush=True)

                if state == 'WAIT_SERVER' and time.monotonic() >= next_connect:
                    next_connect = time.monotonic() + 1
                    try:
                        tcp = socket.create_connection((args.host, args.tcp_port), timeout=0.5)
                        tcp.setblocking(False)
                    except OSError as exc:
                        tcp = None
                        if not server_warning:
                            print(f'WAIT SERVER: {exc}; retrying, bridge remains running.', flush=True)
                            server_warning = True
                    else:
                        epoch = int(time.time())
                        if not 1767225600 <= epoch <= 2147480000:
                            raise ValueError('Mac UTC date outside lab supported interval')
                        time_packet = boot + epoch.to_bytes(4, 'big') + session
                        state = 'WAIT_ACK'
                        send_frame(TIME, time_packet)
                        print(f'TIME SENT {epoch} UTC; waiting for matching ACK.', flush=True)

                if tcp is not None:
                    try:
                        readable, writable, _ = select.select([tcp], [tcp] if queued else [], [], 0)
                        if writable:
                            n = tcp.send(queued)
                            if n == 0: raise ConnectionError('TCP write returned zero')
                            del queued[:n]
                            uplink += n
                        if readable:
                            incoming = tcp.recv(4096)
                            if not incoming:
                                close_tcp('server closed; waiting for next STM32 boot')
                                state = 'WAIT_BOOT'
                            elif state == 'ACTIVE':
                                for offset in range(0, len(incoming), 512):
                                    block = incoming[offset:offset+512]
                                    send_frame(DATA, session + block)
                                    downlink += len(block)
                            else:
                                close_tcp('server sent bytes before time ACK')
                                state = 'WAIT_BOOT'
                    except (OSError, ConnectionError) as exc:
                        close_tcp(str(exc))
                        state = 'WAIT_BOOT'
                        print('Reset STM32 for a new session; scripts remain running.', flush=True)
        finally:
            close_tcp('bridge stopping or serial device disconnected')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--port', default='/dev/cu.usbmodem103')
    ap.add_argument('--baud', type=int, default=115200)
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--tcp-port', type=int, default=4443)
    ap.add_argument('--list-ports', action='store_true')
    args = ap.parse_args()
    try:
        import serial
        from serial.tools import list_ports
    except ImportError:
        ap.error('Install pyserial in the active Python environment')
    if args.list_ports:
        for p in list_ports.comports(): print(f'{p.device}\t{p.description}\t{p.hwid}')
        return 0
    try:
        if not ipaddress.ip_address(args.host).is_loopback:
            ap.error('--host must be a numeric loopback address')
    except ValueError:
        ap.error('--host must be a numeric loopback address')
    while True:
        try:
            run_port(args, serial)
        except (OSError, serial.SerialException) as exc:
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
