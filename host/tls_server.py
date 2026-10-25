#!/usr/bin/env python3
"""Persistent local TLS 1.3 lab server; one connection at a time.
A failed/reset/timed-out connection is logged and does not stop the listener.
"""
import argparse
from pathlib import Path
import socket
import ssl
from application_payload import RESPONSE, receive_request


def serve_one(ctx, raw, timeout, number):
    raw.settimeout(timeout)
    with raw:
        with ctx.wrap_socket(raw, server_side=True) as conn:
            print(f'[{number}] NEGOTIATED', conn.version(), conn.cipher(), flush=True)
            if conn.version() != 'TLSv1.3' or conn.cipher()[0] != 'TLS_AES_128_GCM_SHA256':
                raise RuntimeError('Unexpected protocol or cipher')
            receive_request(conn)
            conn.sendall(RESPONSE)
            print(f'[{number}] APPLICATION: 1000 bytes received and sent.', flush=True)
            plain = conn.unwrap()
            plain.close()
            print(f'[{number}] DONE: orderly TLS shutdown.', flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--port', type=int, default=4443)
    ap.add_argument('--timeout', type=float, default=300,
                    help='per-socket-operation timeout in seconds, default 300')
    args = ap.parse_args()
    if args.timeout <= 0: ap.error('--timeout must be positive')
    if not ssl.HAS_TLSv1_3: ap.error('This Python/OpenSSL does not support TLS 1.3')
    certs = Path(__file__).resolve().parent / 'certs'
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certs / 'server.pem', certs / 'server-key.pem')
    ctx.set_ecdh_curve('prime256v1')
    ctx.num_tickets = 0
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('127.0.0.1', args.port))
        listener.listen(5)
        number = 0
        print(f'LISTENING 127.0.0.1:{args.port}; persistent server; Ctrl+C to stop.', flush=True)
        while True:
            raw, address = listener.accept()
            number += 1
            print(f'[{number}] CONNECTED {address}', flush=True)
            try:
                serve_one(ctx, raw, args.timeout, number)
            except (OSError, ssl.SSLError, RuntimeError, ValueError) as exc:
                print(f'[{number}] SESSION FAILED: {type(exc).__name__}: {exc}', flush=True)
            finally:
                raw.close()
            print('WAITING for next connection.', flush=True)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('\nServer stopped.')
