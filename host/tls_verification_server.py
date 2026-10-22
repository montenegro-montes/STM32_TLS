#!/usr/bin/env python3
"""Isolated persistent TLS server for certificate verification tests.
A server-side EOF/alert alone is NOT proof that a negative test passed.
"""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import socket
import ssl

CASES = ('valid', 'wrong-ca', 'wrong-name', 'expired', 'future')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--case', choices=CASES, required=True)
    ap.add_argument('--fixtures', type=Path,
                    default=Path(__file__).resolve().parent / 'verification_certs')
    ap.add_argument('--port', type=int, default=4443)
    ap.add_argument('--bind', default='127.0.0.1')
    ap.add_argument('--timeout', type=float, default=300)
    ap.add_argument('--max-connections', type=int, default=0,
                    help='stop after this many connections; 0 means unlimited')
    ap.add_argument('--log', type=Path, help='optional append-only JSONL evidence file')
    ap.add_argument('--keylog-file', type=Path,
                    help='private NSS-format TLS secrets for an authorized lab capture')
    args = ap.parse_args()
    if args.timeout <= 0: ap.error('--timeout must be positive')
    if args.max_connections < 0: ap.error('--max-connections must not be negative')
    if not ssl.HAS_TLSv1_3: ap.error('Python/OpenSSL must support TLS 1.3')
    manifest = json.loads((args.fixtures / 'manifest.json').read_text())
    info = manifest['cases'][args.case]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    if args.keylog_file:
        ctx.keylog_filename = str(args.keylog_file)
    ctx.load_cert_chain(args.fixtures / f'{args.case}.pem', args.fixtures / 'server-key.pem')
    ctx.set_ecdh_curve('prime256v1')
    ctx.num_tickets = 0
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((args.bind, args.port))
        listener.listen(5)
        print(f'CASE={args.case}; certificate SHA256={info["certificate_sha256"]}', flush=True)
        print(f'LISTENING {args.bind}:{args.port}. Match firmware tls_verify_case.', flush=True)
        number = 0
        while args.max_connections == 0 or number < args.max_connections:
            raw, address = listener.accept()
            number += 1
            record = {'time_utc': datetime.now(timezone.utc).isoformat(), 'connection': number,
                'case': args.case, 'certificate_sha256': info['certificate_sha256'],
                'trusted_ca_sha256': manifest['trusted_ca_sha256'],
                'server_handshake_complete': False, 'application_ok': False,
                'orderly_shutdown': False}
            raw.settimeout(args.timeout)
            try:
                with raw:
                    with ctx.wrap_socket(raw, server_side=True) as conn:
                        record['server_handshake_complete'] = True
                        record['version'] = conn.version()
                        record['cipher'] = conn.cipher()[0]
                        print(f'[{number}] NEGOTIATED {conn.version()} {conn.cipher()[0]}', flush=True)
                        if conn.version() != 'TLSv1.3' or conn.cipher()[0] != 'TLS_AES_128_GCM_SHA256':
                            raise RuntimeError('Unexpected protocol/cipher')
                        if args.case != 'valid':
                            print('WARNING: negative fixture reached server handshake completion; '
                                  'check firmware verdict. This is not a PASS.', flush=True)
                        message = bytearray()
                        while not message.endswith(b'\n'):
                            block = conn.recv(1)
                            if not block: raise RuntimeError('EOF before application request')
                            message.extend(block)
                            if len(message) > 64: raise RuntimeError('Application request too long')
                        if message != b'STM32 TLS13 PING\n': raise RuntimeError('Unexpected message')
                        conn.sendall(b'MAC TLS13 PONG\n')
                        record['application_ok'] = True
                        plain = conn.unwrap()
                        plain.close()
                        record['orderly_shutdown'] = True
                        print(f'[{number}] PING/PONG and orderly shutdown.', flush=True)
            except (OSError, ssl.SSLError, RuntimeError, ValueError) as exc:
                record['error_type'] = type(exc).__name__
                record['error'] = str(exc)
                print(f'[{number}] SESSION: {type(exc).__name__}: {exc}', flush=True)
            finally:
                raw.close()
                if args.log:
                    with args.log.open('a', encoding='utf-8') as log:
                        log.write(json.dumps(record) + '\n')
            print('WAITING; acceptance verdict must be read on the STM32.', flush=True)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('\nVerification server stopped.')
