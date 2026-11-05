#!/usr/bin/env python3
"""Serve manually triggered STM32 connections and preserve per-attempt evidence.

Server exit codes are never interpreted as STM32 acceptance verdicts.
This runner does not reset the board or acquire timing or energy samples.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import ssl
import subprocess
import sys
import threading
from signature_profiles import profile as signature_profile
from application_payload import APPLICATION_BYTES, RESPONSE

OPENSSL = Path('/opt/mtc/openssl.sh')
X509_SERVER = Path('/opt/stm32-lab/host/tls_verification_server.py')
GROUPS = ('P-256', 'SecP256r1MLKEM768', 'X25519MLKEM768')
SCENARIOS = ('valid', 'wrong-ca', 'wrong-name', 'expired', 'future')


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def write_json(path, value):
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture_path(parser, root, value):
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = root / candidate
    candidate = candidate.resolve()
    if root not in candidate.parents or not candidate.is_file():
        parser.error('Credential files must exist inside --fixtures')
    return candidate


def stop_process(process):
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', choices=('x509', 'mtc-standalone', 'mtc-landmark',
                                          'mtc-landmark-unavailable', 'mtc-reconnect',
                                          'mtc-coverage-reconnect', 'mtc-landmark-expired',
                                          'mtc-landmark-corrupted'), required=True)
    parser.add_argument('--group', choices=GROUPS, required=True)
    parser.add_argument('--scenario', choices=SCENARIOS, default='valid')
    parser.add_argument('--repetitions', type=int, default=1)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--firmware-id', required=True,
                        help='operator-supplied firmware identity, not proof of flashed bytes')
    parser.add_argument('--fixtures', type=Path, default=Path('/fixtures'))
    parser.add_argument('--results', type=Path, default=Path('/results'))
    parser.add_argument('--attempt-timeout', type=float, default=300,
                        help='includes waiting for a manual board reset and TCP connection')
    parser.add_argument('--connection-timeout', type=float, default=120)
    parser.add_argument('--mtc-cert', help='certificate path relative to --fixtures')
    parser.add_argument('--mtc-key', help='laboratory key path relative to --fixtures')
    parser.add_argument('--mtc-id', help='selected server credential ID from the MTC fixture')
    parser.add_argument('--mtc-standalone-trust')
    parser.add_argument('--mtc-landmark-id')
    parser.add_argument('--mtc-landmark-trust')
    parser.add_argument('--mtc-landmark-cert')
    parser.add_argument('--mtc-landmark-key')
    parser.add_argument('--mtc-ca')
    parser.add_argument('--mtc-ca-root')
    parser.add_argument('--signature',default='P-256/SHA-256')
    parser.add_argument('--sigalg')
    parser.add_argument('--generated-credentials',action='store_true',
                        help='use the generated profile bundle, including profile-zero P-256')
    parser.add_argument('--x509-depth',type=int,choices=(2,3,4),default=2)
    parser.add_argument('--x509-omit-intermediate',type=int,choices=(1,2))
    args = parser.parse_args()
    selection=signature_profile(args.signature)
    generated_credentials=args.generated_credentials or selection.id!=0
    if args.sigalg and args.sigalg!=selection.sigalg:parser.error('Signature profile and TLS scheme disagree')
    if args.repetitions < 1:
        parser.error('--repetitions must be positive')
    if args.attempt_timeout <= 0 or args.connection_timeout <= 0:
        parser.error('timeouts must be positive')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', args.run_id):
        parser.error('--run-id must be a simple name of at most 128 characters')
    if not OPENSSL.is_file():
        parser.error('The base image must provide /opt/mtc/openssl.sh')
    fixtures = args.fixtures.resolve()
    pair_options = (args.mtc_standalone_trust, args.mtc_landmark_id,
                    args.mtc_landmark_trust, args.mtc_landmark_cert,
                    args.mtc_landmark_key, args.mtc_ca, args.mtc_ca_root)
    pair_requested = any(pair_options)
    if args.case in ('mtc-landmark-unavailable', 'mtc-reconnect', 'mtc-coverage-reconnect',
                     'mtc-landmark-expired', 'mtc-landmark-corrupted') and (
            not all(pair_options) or args.group != 'X25519MLKEM768'):
        parser.error('MTC pair cases require both candidates and X25519MLKEM768')
    if pair_requested and (args.case == 'x509' or not all(pair_options)):
        parser.error('MTC server pair requires all seven pair arguments and an MTC case')
    intermediate_pems=[];wire_hashes=[]
    if args.case == 'x509':
        if any((args.mtc_cert, args.mtc_key, args.mtc_id)):
            parser.error('MTC arguments cannot be used with X.509')
        certificate = fixture_path(parser, fixtures, f'verification_certs/{args.scenario}.pem')
        key = fixture_path(parser, fixtures, 'verification_certs/server-key.pem')
        fixture_manifest = fixture_path(parser, fixtures, 'verification_certs/manifest.json')
        manifest = json.loads(fixture_manifest.read_text())
        fixture_info = manifest['cases'][args.scenario]
        der = ssl.PEM_cert_to_DER_cert(certificate.read_text())
        if hashlib.sha256(der).hexdigest() != fixture_info['certificate_sha256']:
            parser.error('Certificate DER hash does not match the fixture manifest')
        if manifest.get('x509_depth',2)!=args.x509_depth:
            parser.error('Requested depth differs from the fixture manifest')
        if args.x509_depth>2:
            chain_path=fixture_path(parser,fixtures,'verification_certs/intermediates.pem')
            intermediate_pems=re.findall(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',chain_path.read_bytes(),re.S)
        wire_hashes=[hashlib.sha256(der).hexdigest()]+[
            hashlib.sha256(ssl.PEM_cert_to_DER_cert(p.decode())).hexdigest() for p in intermediate_pems]
        if (len(wire_hashes)!=args.x509_depth-1 or manifest['trusted_ca_sha256'] in wire_hashes or
                wire_hashes!=fixture_info.get('wire_certificate_sha256',[fixture_info['certificate_sha256']])):
            parser.error('X.509 chain order/count/hash mismatch or root present on wire')
        if args.x509_omit_intermediate:
            if args.scenario!='valid' or args.x509_omit_intermediate>len(intermediate_pems):
                parser.error('Omission test requires a valid leaf and an existing intermediate')
            del intermediate_pems[args.x509_omit_intermediate-1]
            del wire_hashes[args.x509_omit_intermediate]
    else:
        if args.x509_depth!=2 or args.x509_omit_intermediate:
            parser.error('X.509 depth/omission arguments do not apply to MTC')
        if args.scenario != 'valid':
            parser.error('MTC negative scenarios need their own future fixtures and client checks')
        if not all((args.mtc_cert, args.mtc_key, args.mtc_id)):
            parser.error('MTC requires --mtc-cert, --mtc-key and --mtc-id')
        if not re.fullmatch(r'[0-9]+(?:\.[0-9]+)+', args.mtc_id):
            parser.error('--mtc-id must be the dotted identifier from the fixture')
        certificate = fixture_path(parser, fixtures, args.mtc_cert)
        key = fixture_path(parser, fixtures, args.mtc_key)
        if pair_requested:
            if not re.fullmatch(r'[0-9]+(?:\.[0-9]+)+', args.mtc_landmark_id):
                parser.error('--mtc-landmark-id must be a dotted identifier')
            standalone_trust = fixture_path(parser, fixtures, args.mtc_standalone_trust)
            landmark_trust = fixture_path(parser, fixtures, args.mtc_landmark_trust)
            landmark_cert = fixture_path(parser, fixtures, args.mtc_landmark_cert)
            landmark_key = fixture_path(parser, fixtures, args.mtc_landmark_key)
            mtc_ca = fixture_path(parser, fixtures, args.mtc_ca)
            mtc_ca_root = fixture_path(parser, fixtures, args.mtc_ca_root)
        fixture_manifest = None
        fixture_info = None

    args.results.mkdir(parents=True, exist_ok=True)
    results = args.results / args.run_id
    results.mkdir(exist_ok=False)
    chain_file=None
    if intermediate_pems:
        chain_file=results/'sent-intermediates.pem'
        chain_file.write_bytes(b'\n'.join(intermediate_pems)+b'\n')
    version = subprocess.run([str(OPENSSL), 'version', '-a'], text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True)
    (results / 'openssl-version.txt').write_text(version.stdout)
    config = {
        'started_utc': utc_now(), 'run_id': args.run_id,
        'case': args.case, 'requested_group': args.group,
        'credential_scenario': args.scenario, 'repetitions': args.repetitions,
        'firmware_id_operator_supplied': args.firmware_id,
        'source_commit': os.environ.get('LAB_SOURCE_COMMIT'),
        'source_state': os.environ.get('LAB_SOURCE_STATE'),
        'declared_base_image': os.environ.get('LAB_BASE_IMAGE'),
        'image_id_operator_supplied': os.environ.get('LAB_IMAGE_ID'),
        'python_version': sys.version, 'python_ssl_version': ssl.OPENSSL_VERSION,
        'server_backend': 'python-ssl' if args.case == 'x509' and args.group == 'P-256' and not generated_credentials else 'patched-openssl',
        'generated_credentials':generated_credentials,
        'application_exchange': 'reverse-line-1000-v1',
        'application_bytes_per_direction': APPLICATION_BYTES,
        'x509_depth':args.x509_depth if args.case=='x509' else None,
        'x509_omit_intermediate':args.x509_omit_intermediate,
        'wire_certificate_sha256':wire_hashes if args.case=='x509' else None,
        'signature_profile': selection.name,'requested_tls_sigalg':selection.sigalg,
        'certificate_path': str(certificate), 'certificate_sha256_pem': sha256(certificate),
        'fixture_manifest_sha256': sha256(fixture_manifest) if fixture_manifest else None,
        'fixture_info': fixture_info, 'mtc_selected_id': args.mtc_id,
        'mtc_server_pair': pair_requested,
        'mtc_landmark_id': args.mtc_landmark_id if pair_requested else None,
        'mtc_pair_file_sha256': ({
            'standalone_trust': sha256(standalone_trust),
            'landmark_trust': sha256(landmark_trust),
            'landmark_cert': sha256(landmark_cert),
            'ca': sha256(mtc_ca), 'ca_root': sha256(mtc_ca_root),
        } if pair_requested else None),
        'runner_sha256': sha256(Path(__file__)), 'x509_server_sha256': sha256(X509_SERVER),
        'attempt_timeout_s': args.attempt_timeout,
        'connection_timeout_s': args.connection_timeout,
        'negotiated_group': None, 'client_verdict': None,
        'stm32_compute_time_ns': None, 'stm32_energy_j': None,
        'evidence_scope': 'server execution only; firmware verdict and external acquisition required',
    }
    write_json(results / 'configuration.json', config)
    if args.case=='x509':
        print('X.509 chain: D=%d; sent=%d; root excluded; omitted intermediate=%s' %
              (args.x509_depth,len(wire_hashes),args.x509_omit_intermediate),flush=True)
    interrupted = threading.Event()
    active = [None]

    def interrupt(signum, frame):
        interrupted.set()
        if active[0] is not None:
            try:
                os.killpg(active[0].pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGINT, interrupt)
    attempts = []
    for number in range(1, args.repetitions + 1):
        if interrupted.is_set():
            break
        attempt = results / f'attempt-{number:04d}'
        attempt.mkdir(mode=0o700)
        keylog = attempt / 'tls-secrets.keylog'
        descriptor = os.open(keylog, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(descriptor)
        scripted_pong = args.case=='x509' and args.group=='P-256' and generated_credentials
        if args.case == 'x509' and args.group == 'P-256' and not generated_credentials:
            command = [sys.executable, str(X509_SERVER), '--bind', '0.0.0.0',
                       '--port', '4443', '--case', args.scenario,
                       '--fixtures', str(fixtures / 'verification_certs'),
                       '--timeout', str(args.connection_timeout), '--max-connections', '1',
                       '--log', str(attempt / 'server.jsonl'),
                       '--keylog-file', str(keylog)]
        else:
            command = [str(OPENSSL), 's_server', '-accept', '4443', '-tls1_3',
                       '-groups', args.group, '-ciphersuites', 'TLS_AES_128_GCM_SHA256',
                       '-cert', str(certificate), '-key', str(key),
                       '-num_tickets', '0', '-state', '-rev', '-naccept',
                        '2' if args.case in ('mtc-reconnect', 'mtc-coverage-reconnect') else '1',
                       '-keylogfile', str(keylog)]
            if args.case != 'x509':
                command += ['-mtc_id', args.mtc_id]
                if pair_requested:
                    command += ['-mtc_standalone_trust', str(standalone_trust),
                                '-mtc_landmark_id', args.mtc_landmark_id,
                                '-mtc_landmark_trust', str(landmark_trust),
                                '-mtc_landmark_cert', str(landmark_cert),
                                '-mtc_landmark_key', str(landmark_key),
                                '-mtc_ca', str(mtc_ca), '-mtc_ca_root', str(mtc_ca_root)]
            if generated_credentials:
                command += ['-sigalgs',selection.sigalg]
            if chain_file is not None:
                command += ['-cert_chain',str(chain_file)]
            if scripted_pong:
                command.remove('-rev')
                # The fixed numeric response is not an interactive command.
                command += ['-ign_eof']
        record = {'attempt': number, 'started_utc': utc_now(), 'command': command,
                  'timed_out': False, 'interrupted': False, 'server_exit_code': None,
                  'client_verdict': None, 'negotiated_group': None,
                  'tls_keylog_file': str(keylog)}
        print(f'ATTEMPT {number}/{args.repetitions}: wait for the listening message, '
              'then reset the board manually.', flush=True)
        with (attempt / 'server.log').open('x') as log:
            try:
                process = subprocess.Popen(command, stdin=subprocess.PIPE if scripted_pong else subprocess.DEVNULL,
                                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                           text=True, errors='replace', start_new_session=True)
                active[0] = process
                def copy_output(stream):
                    for line in stream:
                        log.write(line)
                        log.flush()
                        print(line, end='', flush=True)

                reader = threading.Thread(target=copy_output, args=(process.stdout,), daemon=True)
                reader.start()
                try:
                    if scripted_pong:
                        # Keep the pipe open through the connection: this pinned
                        # s_server can close TLS on stdin EOF despite -ign_eof.
                        process.stdin.write(RESPONSE.decode('ascii'));process.stdin.flush()
                    process.wait(timeout=args.attempt_timeout)
                except subprocess.TimeoutExpired:
                    record['timed_out'] = True
                finally:
                    stop_process(process)
                    reader.join()
                    process.stdout.close()
                    if process.stdin and not process.stdin.closed:
                        process.stdin.close()
                    record['server_exit_code'] = process.returncode
                    active[0] = None
            except OSError as exc:
                record['launch_error'] = str(exc)
        record['interrupted'] = interrupted.is_set()
        record['tls_keylog_bytes'] = keylog.stat().st_size
        record['tls_keylog_sha256'] = sha256(keylog)
        record['finished_utc'] = utc_now()
        write_json(attempt / 'execution.json', record)
        attempts.append(record)
        print(f'ATTEMPT {number} recorded. Server status is not a client PASS.', flush=True)
    write_json(results / 'summary.json', {
        'finished_utc': utc_now(), 'requested_repetitions': args.repetitions,
        'recorded_attempts': len(attempts), 'interrupted': interrupted.is_set(),
        'attempts': attempts, 'client_verdict': None, 'stm32_energy_j': None,
    })
    if interrupted.is_set():
        return 130
    return 1 if any(a['timed_out'] or a.get('launch_error') or a['server_exit_code'] != 0
                    for a in attempts) else 0


if __name__ == '__main__':
    sys.exit(main())
