#!/usr/bin/env python3
"""Interactive functional scenarios; never build, flash, or infer a board PASS."""
import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import queue
import select
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid

from prepare_run import atomic_text, find_elf_candidates
from session_control import SessionControl
from landmark_phase_help import phase_instructions, mtc_landmark_credential_instructions, mtc_landmark_tls_instructions
from evidence import PacketCapture, stamp
from mtc_key_lookup import find_matching_source_key

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = [
    ('Classical X.509: valid', 'x509', 'P-256', 'valid', 'TLS_VERIFY_VALID', 0),
    ('Classical X.509: untrusted CA', 'x509', 'P-256', 'wrong-ca', 'TLS_VERIFY_WRONG_CA', 1),
    ('Classical X.509: wrong hostname', 'x509', 'P-256', 'wrong-name', 'TLS_VERIFY_WRONG_NAME', 2),
    ('Classical X.509: expired', 'x509', 'P-256', 'expired', 'TLS_VERIFY_EXPIRED', 3),
    ('Classical X.509: not yet valid', 'x509', 'P-256', 'future', 'TLS_VERIFY_FUTURE', 4),
    ('Hybrid X.509: valid', 'x509', 'SecP256r1MLKEM768', 'valid', None, None),
    ('MTC standalone / P-256 [mode 9]', 'mtc-standalone', 'P-256', 'valid', None, None),
    ('MTC standalone / hybrid [mode 9]', 'mtc-standalone', 'SecP256r1MLKEM768', 'valid', None, None),
    ('MTC landmark / P-256 [mode 13]', 'mtc-landmark', 'P-256', 'valid', None, None),
    ('MTC landmark / hybrid [mode 13]', 'mtc-landmark', 'SecP256r1MLKEM768', 'valid', None, None),
]


def section(title):
    print('\n' + '=' * 72)
    print('  ' + title)
    print('=' * 72)


def field(label, value):
    print(f'  {label:<18} {value}')


def expected_client_state(scenario):
    section('CLIENT CHECKS - read after the final breakpoint')
    print('  Expected results only. Do not assign these values in the code.\n')
    if scenario[2] == 'P-256':
        error = {'valid': 0, 'wrong-ca': -188, 'wrong-name': -322,
                 'expired': -151, 'future': -150}[scenario[3]]
        for label, value in (('tls_verify_executed_case', scenario[5]),
                             ('tls_verify_expected_error', error),
                             ('tls_verify_actual_error', error),
                             ('tls_verify_result', 0), ('tls_verify_done', 1),
                             ('tls_verify_passed', 1),
                             ('tls_verify_handshake_ok', int(scenario[3] == 'valid'))):
            print(f'  {label:<30} = {value}')
    else:
        for label, value in (('tls_hybrid_group', 'SecP256r1MLKEM768'),
                             ('tls_hybrid_group_ok', 1),
                             ('tls_hybrid_application_ok', 1),
                             ('tls_hybrid_passed', 1), ('tls_hybrid_result', 0)):
            print(f'  {label:<30} = {value}')
    timing = 'tls_verify_timing' if scenario[2] == 'P-256' else 'tls_hybrid_timing'
    print('\n  TARGET WALL TIMING - read observed values after the final breakpoint:')
    print('  ' + timing + '.done must be 1 before reading timings.')
    print('  ' + timing + '.elapsed_ms[0..11], .observed_mask, .total_elapsed_ms')
    print('  Phase 6 = handshake including UART waits; 8/9 = application; 10 = shutdown.')
    print('  Unobserved phases are UINT32_MAX; do not replace them with zero.')
    print('\n  Server exit status alone does not establish a client PASS.')


def server_event(line):
    text = line.strip()
    if re.match(r'ATTEMPT [0-9]+/[0-9]+:', text):
        print('\n  ' + text.split(':', 1)[0])
    elif text == 'ACCEPT' or text.startswith('LISTENING '):
        print('\n  SERVER READY - TCP remains blocked until your confirmation.\n', flush=True)
    elif text == 'CONNECTION ESTABLISHED':
        print('  [server] TLS handshake completed.', flush=True)
    elif text.startswith(('Protocol version:', 'Ciphersuite:')):
        print('  [server] ' + text, flush=True)
    elif text == 'CONNECTION CLOSED':
        print('  [server] Connection closed.', flush=True)
    elif any(word in text.lower() for word in ('error', 'failed', 'failure', 'timeout', 'timed out', 'traceback')):
        print('  [diagnostic] ' + text, flush=True)


def ask(message):
    return input(message).strip()


def stop_child(process):
    if process is None or process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGINT)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()


def wait_for_board(args, list_ports):
    while True:
        deadline = time.monotonic() + args.board_wait
        section('BOARD CONNECTION')
        print(f'  Connect the ST-LINK USB port. Waiting up to {args.board_wait:g} seconds.')
        while time.monotonic() < deadline:
            ports = list(list_ports.comports())
            if args.port:
                matches = [p for p in ports if p.device == args.port]
            else:
                matches = [p for p in ports if p.vid == 0x0483 and (
                    p.pid in (0x3748, 0x374A, 0x374B, 0x374E, 0x374F, 0x3752) or
                    'STLINK' in ((p.description or '') + (p.product or '')).upper().replace('-', ''))]
            if matches:
                if len(matches) == 1:
                    return matches[0].device
                print('Multiple ST-LINK ports found:')
                for index, port in enumerate(matches, 1):
                    print(f'  {index}. {port.device}: {port.description}; serial={port.serial_number}')
                choice = ask('Select a port number, or q to exit: ')
                if choice.lower() == 'q':
                    return None
                if choice.isdigit() and 1 <= int(choice) <= len(matches):
                    return matches[int(choice) - 1].device
            time.sleep(0.5)
        print('No matching board detected. Check the ST-LINK USB cable/connector.')
        for port in list_ports.comports():
            print(f'  Available port: {port.device}: {port.description}')
        if ask('Press Enter to wait again, or q to exit: ').lower() == 'q':
            return None


class Bridge:
    def __init__(self, session, args):
        self.session, self.args = session, args
        self.process = self.reader = self.port = self.log_path = None
        self.evidence_dir = None
        self.last_status = 'Not started'
        self.control = SessionControl(session / 'tcp-session.json')
        self.state_lock = threading.Lock()
        self.state = {'serial_ready': False, 'boot_id': None, 'boot_monotonic': None}
        self.events = []

    def snapshot(self):
        with self.state_lock:
            state = dict(self.state)
        state['process_alive'] = self.process is not None and self.process.poll() is None
        return state

    def attempt_events(self, attempt_id):
        with self.state_lock:
            return [dict(e) for e in self.events if e.get('attempt_id') == attempt_id]

    def pause_sessions(self):
        self.control.revoke()

    def allow_one_session(self, attempt_id, boot_id, deadline):
        self.control.issue(attempt_id, boot_id, deadline)
        self.last_status = 'Permission issued for this attempt and boot only'

    def stop(self):
        self.pause_sessions()
        stop_child(self.process)
        if self.reader is not None:
            self.reader.join(timeout=2)
        self.process = self.reader = None
        with self.state_lock:
            self.state['serial_ready'] = False
        self.last_status = 'Stopped'

    def start(self, port):
        self.stop()
        self.port = port
        self.last_status = 'Starting'
        with self.state_lock:
            self.state = {'serial_ready': False, 'boot_id': None, 'boot_monotonic': None}
        ready = threading.Event()
        self.log_path = self.session / f'bridge-{time.time_ns()}.log'
        log_path = self.log_path
        evidence_dir = self.session / (self.log_path.stem + '-evidence')
        self.evidence_dir = evidence_dir
        command = [sys.executable, '-u', str(ROOT / 'host/uart_tcp_bridge.py'),
                   '--port', port, '--baud', str(self.args.baud),
                   '--host', '127.0.0.1', '--tcp-port', '4443',
                   '--session-gate', str(self.control.path),
                   '--evidence-dir', str(evidence_dir)]
        process = subprocess.Popen(command, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True,
                                   errors='replace', start_new_session=True)
        self.process = process

        def output():
            try:
                with log_path.open('x') as log:
                    for line in process.stdout:
                        log.write(line)
                        log.flush()
                        if not line.startswith('BRIDGE_EVENT '):
                            continue
                        try:
                            item = json.loads(line[len('BRIDGE_EVENT '):])
                        except ValueError:
                            continue
                        with self.state_lock:
                            self.events.append(item)
                            name = item.get('event')
                            if name == 'ready':
                                self.state['serial_ready'] = True
                                self.last_status = 'Ready; TCP blocked until attempt confirmation'
                                ready.set()
                            elif name == 'boot':
                                self.state.update(boot_id=item['boot_id'],
                                                  boot_monotonic=item['monotonic'])
                                self.last_status = 'Boot observed; waiting for permission'
                            elif name == 'serial_error':
                                self.state['serial_ready'] = False
                                self.last_status = 'Serial unavailable: ' + item.get('reason', '')
                            elif name == 'active':
                                self.last_status = 'TLS transport active; client verdict unknown'
                            elif name == 'closed':
                                self.last_status = 'Session closed; next attempt needs a new reset'
                            elif name == 'attempt_error':
                                self.last_status = item.get('reason', 'Transport error')
            finally:
                process.stdout.close()
                with self.state_lock:
                    self.state['serial_ready'] = False

        self.reader = threading.Thread(target=output, daemon=True)
        self.reader.start()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if ready.wait(timeout=0.2) and self.snapshot()['serial_ready']:
                field('Board detected', port)
                field('Bridge', 'READY - serial access requested exclusively')
                return True
            if process.poll() is not None:
                break
        print('Bridge not ready. Close other serial clients and check the selected port.')
        print('Bridge log: ' + str(log_path))
        self.stop()
        return False

    def ensure(self, list_ports):
        connected = {port.device for port in list_ports.comports()}
        state = self.snapshot()
        if state['process_alive'] and state['serial_ready'] and self.port in connected:
            return True
        self.stop()
        port = wait_for_board(self.args, list_ports)
        return port is not None and self.start(port)


def instructions(scenario):
    title, case, group, credential, macro, value = scenario
    section('SELECTED SCENARIO: ' + title)
    if case != 'x509':
        print('  Use the dedicated MTC launcher from numbered scenarios 7-10.')
        print('  This X.509 runner cannot start an MTC server.')
        return False
    section('1/4  CLIENT CONFIGURATION')
    print('  File to edit in the project you build and flash:\n')
    print('    ' + str(ROOT / 'firmware/wolfSSL_TLS13/Core/Src/main.c'))
    original = ROOT.parent / 'wolfSSL_TLS13/Core/Src/main.c'
    if original.is_file():
        print('\n  If you still build the original project, edit its file instead:')
        print('    ' + str(original))
    print('\n  Set the mode in the USER CODE PD section:\n')
    print('    #define LAB_RUN_TLS13 ' + ('2' if group == 'P-256' else '3'))
    if group == 'P-256':
        print('\n  Inside main(), before HAL_Init(), replace the case assignment:\n')
        print(f'    tls_verify_case = {macro};')
        print(f'\n  Case number: {value}. The assignment in main overrides the header default.')
    else:
        print('\n  No change to tls_verify_case is needed in hybrid mode.')
    section('2/4  BUILD AND FLASH - manual steps')
    print('  1. Save main.c and build the selected project in CubeIDE.')
    print('  2. Flash that build to the board.')
    print('  3. At SERVER READY, RESET once and let the new boot RUN.')
    print('  4. Then press Enter in the menu to permit its TCP connection.')
    print('\n  Keep certificate, hostname and date verification enabled.')
    print('  The menu does not edit, build, flash or reset the client.')
    print('  Keep only the final test breakpoint; do not halt inside the handshake.')
    print('  A previous boot cannot be reused. Resume alone at the old final breakpoint')
    print('  does not start a new test. TCP requires a new boot observed after SERVER READY.')
    return True


def check_fixtures(fixtures, scenario):
    manifest_path = fixtures / 'verification_certs/manifest.json'
    key = fixtures / 'verification_certs/server-key.pem'
    if not key.is_file():
        print('Restore the matching laboratory key locally: ' + str(key))
        return False
    info = json.loads(manifest_path.read_text())['cases'][scenario]
    before = datetime.fromisoformat(info['not_before_utc'])
    after = datetime.fromisoformat(info['not_after_utc'])
    now = datetime.now(timezone.utc)
    suitable = (now < before if scenario == 'future' else
                now >= after if scenario == 'expired' else before <= now < after)
    print('\n  CERTIFICATE WINDOW (UTC)')
    field('Not before', before.strftime('%Y-%m-%d %H:%M:%S'))
    field('Not after', after.strftime('%Y-%m-%d %H:%M:%S'))
    field('Mac time', now.strftime('%Y-%m-%d %H:%M:%S'))
    if not suitable:
        print('The original fixture no longer represents the requested temporal condition.')
        print('Do not bypass date checks or overwrite it. Prepare a separate reviewed fixture generation.')
    return suitable


def choose_elf():
    candidates = find_elf_candidates(ROOT)
    releases = [path for path in candidates if path.parent.name == 'Release']
    default = releases[0] if len(releases) == 1 else (
        candidates[0] if len(candidates) == 1 else None)
    print('\n  AVAILABLE ELF FILES')
    for index, path in enumerate(candidates, 1):
        suffix = ' [default]' if path == default else ''
        print(f'    {index}. {path}{suffix}')
    prompt = ('  Select number or ELF path [Enter = default]: ' if default is not None
              else '  Select number or ELF path: ')
    while True:
        answer = ask(prompt)
        if not answer and default is not None:
            return default
        if answer.isdigit() and 1 <= int(answer) <= len(candidates):
            return candidates[int(answer) - 1]
        if answer and not answer.isdigit():
            return Path(answer).expanduser().resolve()
        print('  Select explicitly; the menu cannot identify the flashed ELF from its filename.')


def execute_attempt(command, name, attempt_id, index, args, session, bridge, results):
    log_path = session / (attempt_id + '-console.log')
    record_path = session / (attempt_id + '-host.json')
    session.chmod(0o700)
    capture = PacketCapture(session, attempt_id)
    record = {'attempt_id': attempt_id, 'attempt_index': index,
              'started_utc': datetime.now(timezone.utc).isoformat(),
              'started_monotonic': time.monotonic(), 'command': command,
              'outcome': 'starting', 'server_exit_code': None,
              'confirmed_boot_id': None, 'client_verdict': None,
              'started_clock': stamp(), 'target_compute_time_ns': None,
              'target_phase_timing': None,
              'bridge_evidence': str(bridge.evidence_dir) if bridge.evidence_dir else None}
    deadline = record['started_monotonic'] + args.attempt_timeout
    messages = queue.Queue()
    process = reader = None
    cancelled = False
    bridge.pause_sessions()

    def read_server(child):
        try:
            with log_path.open('x') as log:
                for line in child.stdout:
                    log.write(line)
                    log.flush()
                    messages.put(('line', line, time.monotonic()))
        except OSError as exc:
            messages.put(('reader_error', str(exc), time.monotonic()))
        finally:
            child.stdout.close()
            messages.put(('eof', '', time.monotonic()))

    section(f'ATTEMPT {index} - fresh server, explicit reset and permission')
    field('Attempt ID', attempt_id)
    field('Total limit', f'{args.attempt_timeout:g} seconds, including your confirmation')
    field('Full server log', log_path)
    ready_at = None
    old_boot = None
    granted = False
    eof = False
    try:
        capture.start()
        process = subprocess.Popen(command, cwd=ROOT, start_new_session=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, errors='replace')
        reader = threading.Thread(target=read_server, args=(process,), daemon=True)
        reader.start()
        while True:
            capture.check()
            while True:
                try:
                    kind, line, observed = messages.get_nowait()
                except queue.Empty:
                    break
                if kind == 'eof':
                    eof = True
                    continue
                if kind == 'reader_error':
                    raise OSError('Server log reader failed: ' + line)
                if args.verbose:
                    print(line, end='', flush=True)
                else:
                    server_event(line)
                text = line.strip()
                if ready_at is None and (text == 'ACCEPT' or text.startswith('LISTENING ')):
                    ready_at = observed
                    old_boot = bridge.snapshot()['boot_id']
                    record['server_ready_monotonic'] = ready_at
                    print('\n  1. RESET the board once and let it RUN (final breakpoint only).')
                    print('  2. Press Enter here after the new boot starts.')
                    print('  Resume alone at the previous final breakpoint is insufficient.')
                    print('  [Enter] Confirm reset / [b] Cancel remaining attempts: ', end='', flush=True)
            if process.poll() is not None and eof:
                record['outcome'] = 'server_completed' if granted else 'server_exited_before_permission'
                break
            if time.monotonic() >= deadline:
                record['outcome'] = 'host_timeout'
                print('\n  Attempt expired. No late confirmation will be accepted.')
                break
            state = bridge.snapshot()
            if not state['process_alive'] or not state['serial_ready']:
                record['outcome'] = 'bridge_unavailable'
                print('\n  Bridge/serial connection unavailable. This attempt cannot continue.')
                break
            errors = [e for e in bridge.attempt_events(attempt_id) if e.get('event') == 'attempt_error']
            if errors:
                record['outcome'] = 'transport_error'
                record['transport_error'] = errors[-1].get('reason')
                print('\n  Transport error: ' + str(record['transport_error']))
                break
            if granted and state['boot_id'] != record['confirmed_boot_id']:
                record['outcome'] = 'unexpected_reset'
                print('\n  New boot during an active attempt. The attempt is invalidated.')
                break
            if ready_at is not None and not granted:
                readable, _, _ = select.select([sys.stdin], [], [], 0.1)
                if readable:
                    answer = sys.stdin.readline()
                    if answer == '':
                        raise EOFError
                    if answer.strip().lower() == 'b':
                        record['outcome'] = 'operator_cancelled'
                        cancelled = True
                        break
                    if answer.strip():
                        print('  Use Enter to confirm or b to cancel: ', end='', flush=True)
                        continue
                    state = bridge.snapshot()
                    fresh = (state['process_alive'] and state['serial_ready'] and
                             state['boot_id'] is not None and state['boot_id'] != old_boot and
                             state['boot_monotonic'] is not None and
                             state['boot_monotonic'] >= ready_at)
                    if not fresh:
                        print('  No new boot observed AFTER this server became ready.')
                        print('  Reset once, let the board run, then press Enter: ', end='', flush=True)
                        continue
                    if process.poll() is not None or time.monotonic() >= deadline:
                        record['outcome'] = 'server_exited_before_permission'
                        break
                    bridge.allow_one_session(attempt_id, state['boot_id'], deadline)
                    record['confirmed_boot_id'] = state['boot_id']
                    record['permission_issued_monotonic'] = time.monotonic()
                    granted = True
                    print('\n  TCP PERMITTED for boot ' + state['boot_id'] + '.')
                    print('  Do not reset again. Wait for the final breakpoint.\n', flush=True)
            else:
                time.sleep(0.05)
    except (KeyboardInterrupt, EOFError):
        record['outcome'] = 'operator_interrupted'
        raise
    except (OSError, ValueError) as exc:
        record['outcome'] = 'host_error'
        record['error'] = str(exc)
        print('\n  Host error: ' + str(exc))
    finally:
        bridge.pause_sessions()
        if process is not None:
            if process.poll() is None:
                try:
                    stopped = subprocess.run(['docker', 'stop', '--time', '5', name],
                                             capture_output=True, text=True, timeout=15)
                    record['container_stop_exit_code'] = stopped.returncode
                    if stopped.returncode:
                        record['container_stop_diagnostic'] = stopped.stderr.strip()
                        print('\n  Check menu-owned container cleanup: ' + name)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    record['container_stop_diagnostic'] = str(exc)
                    print('\n  Could not confirm container cleanup: ' + name)
                finally:
                    stop_child(process)
            record['server_exit_code'] = process.poll()
        if reader is not None:
            reader.join(timeout=3)
            record['console_log_complete'] = not reader.is_alive()
        # Finalize raw UART before stopping PCAP, so connection teardown is covered.
        bridge.stop()
        evidence_manifest = (Path(record['bridge_evidence']) / 'manifest.json'
                             if record['bridge_evidence'] else None)
        record['bridge_evidence_finalized'] = bool(evidence_manifest and evidence_manifest.is_file())
        record['pcap'] = capture.stop()
        if not record['bridge_evidence_finalized'] and record['outcome'] == 'server_completed':
            record['outcome'] = 'capture_incomplete'
        if not record['pcap']['complete'] and record['outcome'] == 'server_completed':
            record['outcome'] = 'capture_incomplete'
        record['finished_clock'] = stamp()
        record['host_attempt_elapsed_ns'] = (record['finished_clock']['monotonic_ns'] -
                                             record['started_clock']['monotonic_ns'])
        record['host_timing_scope'] = 'Includes setup, operator wait, transport and cleanup; not STM32 compute'
        record['finished_utc'] = datetime.now(timezone.utc).isoformat()
        record['bridge_events'] = bridge.attempt_events(attempt_id)
        if record['outcome'] == 'server_completed':
            errors = [e for e in record['bridge_events'] if e.get('event') == 'attempt_error']
            if errors:
                record['outcome'] = 'transport_error'
                record['transport_error'] = errors[-1].get('reason')
            elif record['confirmed_boot_id'] != bridge.snapshot()['boot_id']:
                record['outcome'] = 'unexpected_reset'
            elif record['server_exit_code'] != 0:
                record['outcome'] = 'server_error'
        if record['outcome'] != 'server_completed':
            cancelled = True
            record['remaining_attempts_cancelled'] = True
        record['server_results'] = str(results / attempt_id)
        atomic_text(record_path, json.dumps(record, indent=2) + '\n')
    if cancelled:
        print('  Remaining repetitions stopped. Start a new run explicitly to retry.')
    field('Host outcome', record['outcome'])
    field('Server exit code', record['server_exit_code'])
    field('Client verdict', 'NOT EVALUATED - inspect firmware')
    return record, cancelled


def run_scenario(scenario, args, session, bridge, list_ports):
    if not instructions(scenario):
        ask('Press Enter to return to the menu: ')
        return
    if ask('\n  Build flashed? [Enter] Continue / [b] Back: ').lower() == 'b':
        return
    section('3/4  RUN SETUP')
    elf = choose_elf()
    metadata_path = session / ('prepare-' + uuid.uuid4().hex + '.json')
    prepare = [sys.executable, str(ROOT / 'host/prepare_run.py'),
               '--elf', str(elf), '--metadata', str(metadata_path)]
    if args.results:
        prepare += ['--results', str(args.results)]
    prepared = subprocess.run(prepare, cwd=ROOT, capture_output=True, text=True)
    (session / ('prepare-' + uuid.uuid4().hex + '.log')).write_text(prepared.stdout + prepared.stderr)
    if prepared.returncode:
        section('SETUP FAILED - no server started')
        print(prepared.stdout + prepared.stderr)
        return
    values = json.loads(metadata_path.read_text())['environment']
    print('\n  SELECTED FIRMWARE')
    field('ELF', values['FIRMWARE_ELF'])
    print('  SHA-256:\n    ' + values['FIRMWARE_ID'].removeprefix('sha256:'))
    print('  The menu identifies this file; it does not read back the board.')
    fixtures = args.fixtures or Path(values['STM32_FIXTURES'])
    if not check_fixtures(fixtures, scenario[3]):
        return
    image = args.image or values.get('IMAGE_ID')
    if not image or shutil.which('docker') is None:
        print('An existing Docker image and Docker CLI are required. No build/startup attempted.')
        return
    inspected = subprocess.run(['docker', 'image', 'inspect', '--format', '{{.Id}}', image],
                               capture_output=True, text=True, timeout=30)
    if inspected.returncode:
        print(inspected.stderr.strip())
        return
    image_id = inspected.stdout.strip()
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id):
        raise ValueError('Docker returned an invalid image identity')
    text = ask('\n  Repetitions [Enter = 1]: ')
    if text and (not text.isdigit() or int(text) < 1):
        print('Repetitions must be a positive integer.')
        return
    repetitions = int(text or '1')
    if not bridge.ensure(list_ports):
        return
    run_id = f'{scenario[1]}-{scenario[2]}-{scenario[3]}-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:6]
    results = Path(values['STM32_RESULTS'])
    group_path = results / run_id
    group_path.mkdir(exist_ok=False)
    summary = {'run_id': run_id, 'scenario': scenario[0], 'image_id': image_id,
               'firmware_elf': values['FIRMWARE_ELF'], 'firmware_id': values['FIRMWARE_ID'],
               'flash_confirmed_by_operator_only': True, 'requested_repetitions': repetitions,
               'attempts': [], 'client_verdict': None, 'energy_acquired': False,
               'on_disk_host_source_sha256': {
                   name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                   for name in ('bin/stm32-lab', 'host/scenario_menu.py',
                                'host/uart_tcp_bridge.py', 'host/uart_frames.py',
                                'host/session_control.py', 'host/prepare_run.py', 'host/evidence.py',
                                'host/mtc_key_lookup.py')}}
    section('4/4  SERVER EXECUTION')
    print('  Each repetition uses a separate single-connection server.')
    print('  At SERVER READY, RESET once, let the new boot run, then confirm Enter.')
    print('  The menu keeps reading server events while waiting for you.')
    try:
        for index in range(1, repetitions + 1):
            if not check_fixtures(fixtures, scenario[3]) or not bridge.ensure(list_ports):
                summary['remaining_attempts_not_started'] = True
                break
            attempt_id = f'{run_id}-a{index:04d}'
            name = 'stm32-menu-' + uuid.uuid4().hex[:12]
            command = ['docker', 'run', '--rm', '--init', '--stop-timeout', '5', '--name', name,
                       '-p', '127.0.0.1:4443:4443', '-e', 'LAB_IMAGE_ID=' + image_id,
                       '-v', str(fixtures) + ':/fixtures:ro', '-v', str(results) + ':/results',
                       image_id, '--case', scenario[1], '--group', scenario[2],
                       '--scenario', scenario[3], '--run-id', attempt_id,
                       '--firmware-id', values['FIRMWARE_ID'], '--repetitions', '1',
                       '--attempt-timeout', str(args.attempt_timeout)]
            try:
                record, cancelled = execute_attempt(command, name, attempt_id, index,
                                                    args, session, bridge, results)
            except (KeyboardInterrupt, EOFError):
                recorded = session / (attempt_id + '-host.json')
                if recorded.is_file():
                    summary['attempts'].append(json.loads(recorded.read_text()))
                summary['interrupted'] = True
                raise
            summary['attempts'].append(record)
            atomic_text(group_path / 'menu-summary.json', json.dumps(summary, indent=2) + '\n')
            if cancelled:
                break
    finally:
        bridge.pause_sessions()
        summary['finished_utc'] = datetime.now(timezone.utc).isoformat()
        atomic_text(group_path / 'menu-summary.json', json.dumps(summary, indent=2) + '\n')
    expected_client_state(scenario)
    section('SAVED EVIDENCE')
    field('Run summary', group_path / 'menu-summary.json')
    field('Bridge/menu logs', session)
    ask('\n  [Enter] Return to scenarios: ')


def mtc_merkle_instructions():
    section('MTC MERKLE CORE - offline STM32 test, no TLS server')
    field('Project to build', ROOT / 'firmware/wolfSSL_TLS13')
    print('  The original sibling project does not contain these new modules.')
    print('  In repository Core/Src/main.c, set:')
    print('    #define LAB_RUN_TLS13 4')
    print('  Refresh/reopen the repository project in CubeIDE; build Release and flash.')
    print('  Set a breakpoint on the __NOP() immediately after test_mtc_merkle_run().')
    print('  Reset/resume once. No SERVER READY or Enter permission is used in mode 4.')
    print('  Read these expected results at the final breakpoint; do not assign them:')
    metadata = json.loads((ROOT / 'docs/mtc-merkle-vectors.json').read_text())
    for label, value in (('mtc_selftest_done', 1), ('mtc_selftest_passed', 1),
                         ('mtc_selftest_result', 0), ('mtc_selftest_failures', 0),
                         ('mtc_selftest_first_failure', 0),
                         ('mtc_selftest_checks', metadata['expected_checks']),
                         ('mtc_selftest_expected_checks', metadata['expected_checks'])):
        print(f'    {label:<30} = {value}')
    print('  On failure, record first_failure, expected and actual before resetting.')
    print('  expected/actual remain -999 when no comparison failed; this is normal.')
    print('  This checks a shared Merkle primitive, not standalone/landmark TLS support.')
    print('  It acquires no timing, peak-memory or energy samples.')
    field('Detailed procedure', ROOT / 'docs/mtc-merkle-step.md')



def mtc_codec_instructions():
    section('MTC PROOF/ENTRY CODEC - offline STM32 test, no host server')
    field('Project to build', ROOT / 'firmware/wolfSSL_TLS13')
    print('  Refresh the repository project in CubeIDE to discover the new mtc_core files.')
    print('  In Core/Src/main.c, set: #define LAB_RUN_TLS13 5')
    print('  Build Release, flash, and break at __NOP() after test_mtc_codec_run().')
    print('  Reset/resume once. No Docker, bridge or SERVER READY permission is used.')
    print('  Mode 5 first reruns the existing Merkle regression, then the codec checks.')
    print('  Expected debugger results only; do not assign these values:')
    metadata = json.loads((ROOT / 'docs/mtc-codec-vectors.json').read_text())
    for label, value in (('mtc_codec_done', 1), ('mtc_codec_passed', 1),
                         ('mtc_codec_result', 0), ('mtc_codec_failures', 0),
                         ('mtc_codec_checks', metadata['expected_checks']),
                         ('mtc_codec_expected_checks', metadata['expected_checks']),
                         ('mtc_codec_merkle_result', 0),
                         ('mtc_selftest_passed', 1), ('mtc_selftest_checks', 535)):
        print(f'    {label:<32} = {value}')
    print('  On failure, also save:')
    for name in ('mtc_codec_first_failure', 'mtc_codec_expected', 'mtc_codec_actual',
                 'mtc_codec_failure_phase', 'mtc_codec_failure_vector', 'mtc_codec_failure_offset'):
        print('    ' + name)
    print('  These checks do not authenticate cosignatures/CA or enable MTC TLS.')
    field('Detailed procedure', ROOT / 'docs/mtc-codec-step.md')



def mtc_auth_instructions():
    section('MTC CA AND COSIGNATURES - offline STM32 test')
    field('Project to build', ROOT / 'firmware/wolfSSL_TLS13')
    print('  Refresh the project; set #define LAB_RUN_TLS13 6 in Core/Src/main.c.')
    print('  Build Release, flash, and break at __NOP() after test_mtc_auth_run().')
    print('  Reset/resume once. No host process, Docker or bridge is needed.')
    print('  The test uses an explicit fixture clock, including rejection tests outside validity.')
    print('  Expected debugger results only; do not assign these values:')
    metadata = json.loads((ROOT / 'docs/mtc-auth-vectors.json').read_text())
    for label, value in (('mtc_auth_done', 1), ('mtc_auth_passed', 1),
                         ('mtc_auth_result', 0), ('mtc_auth_checks', metadata['expected_checks']),
                         ('mtc_auth_failures', 0), ('mtc_auth_codec_result', 0),
                         ('mtc_codec_checks', 1158), ('mtc_codec_passed', 1),
                         ('mtc_selftest_checks', 535), ('mtc_selftest_passed', 1)):
        print(f'    {label:<30} = {value}')
    field('Fixture test epoch', metadata['test_epoch'])
    print('  On failure, save mtc_auth_first_failure, mtc_auth_expected, mtc_auth_actual,')
    print('  mtc_auth_failure_phase and mtc_auth_failure_vector before resetting.')
    print('  This authenticates CA/policy and subtree signatures, not a TLS peer identity.')
    field('Detailed procedure', ROOT / 'docs/mtc-auth-step.md')



def mtc_credential_instructions():
    section('STANDALONE SERVER CREDENTIAL - offline STM32 test')
    field('Project to build', ROOT / 'firmware/wolfSSL_TLS13')
    print('  Refresh the project; set #define LAB_RUN_TLS13 7 in Core/Src/main.c.')
    print('  tls_verify_case is unused in this mode.')
    print('  Build Release, flash, and break at __NOP() after test_mtc_credential_run().')
    print('  Reset/resume once. No host process, Docker, bridge or Enter permission is needed.')
    print('  Firmware mode 7 is offline; menu scenario 7 uses network firmware mode 9.')
    print('  The test uses explicit fixture time and an explicit local revocation policy.')
    print('  Expected debugger results only; do not assign these values:')
    metadata = json.loads((ROOT / 'docs/mtc-credential-vectors.json').read_text())
    for label, value in (('mtc_cred_done', 1), ('mtc_cred_passed', 1),
                         ('mtc_cred_result', 0), ('mtc_cred_checks', metadata['expected_checks']),
                         ('mtc_cred_failures', 0), ('mtc_cred_auth_result', 0),
                         ('mtc_auth_checks', 109), ('mtc_auth_passed', 1),
                         ('mtc_codec_checks', 1158), ('mtc_codec_passed', 1),
                         ('mtc_selftest_checks', 535), ('mtc_selftest_passed', 1)):
        print(f'    {label:<30} = {value}')
    print('  On failure, save mtc_cred_first_failure, mtc_cred_expected, mtc_cred_actual,')
    print('  mtc_cred_failure_phase, mtc_cred_failure_vector and mtc_cred_failure_offset.')
    print('  A verified credential does not prove TLS key possession or peer negotiation.')
    field('Detailed procedure', ROOT / 'docs/mtc-credential-step.md')


def mtc_landmark_instructions():
    section('LANDMARK TRUST STORE - offline board test, firmware mode 10')
    field('Project to build', ROOT / 'firmware/wolfSSL_TLS13')
    print('  Optional next test: set LAB_RUN_TLS13 10, build Release and flash.')
    print('  Break at __NOP() after test_mtc_landmark_run(). Reset/resume once.')
    print('  No host, Docker, bridge, live clock or Enter permission is required.')
    metadata = json.loads((ROOT / 'docs/mtc-landmark-vectors.json').read_text())
    print('  Expected debugger results only; never assign these values:')
    for name, value in (('mtc_lm_done', 1), ('mtc_lm_passed', 1),
                        ('mtc_lm_result', 0), ('mtc_lm_checks', metadata['expected_checks']),
                        ('mtc_lm_failures', 0), ('mtc_lm_first_failure', 0),
                        ('mtc_lm_regression_result', 0), ('mtc_lm_auth_result', 0)):
        print(f'    {name:<30} = {value}')
    print('  Mode 8 and its earlier regressions run first; their verdicts must pass.')
    print('  On failure save mtc_lm_actual, mtc_lm_expected, mtc_lm_failure_phase')
    print('  and mtc_lm_failure_case before resetting.')
    print('  Membership only: no full landmark credential or TLS authentication yet.')
    print('  Firmware mode 10 differs from landmark hybrid network scenario 10.')
    print('  Mode 9 stays selected until you explicitly choose this offline test.')
    field('Detailed procedure', ROOT / 'docs/mtc-landmark-step.md')


def mtc_network_instructions():
    section('MTC STANDALONE - real TLS network test, firmware mode 9')
    field('Project to build', ROOT / 'firmware/wolfSSL_TLS13')
    print('  Set LAB_RUN_TLS13 9; use MTC_NETWORK_P256 for the first run.')
    print('  Build Release and flash manually. Break after mtc_network_fixture_run().')
    print('  The host uses live UTC and requires the matching local server key.')
    print('  Numbered scenarios 7/8 launch the dedicated runner and its owned bridge.')
    print('  Or close this menu and run:')
    print('    ./bin/stm32-mtc --run --mode8-verified')
    print('  Default ELF: this repository Release/wolfSSL_TLS13.elf.')
    print('  At SERVER READY reset once, let the board RUN, then press Enter.')
    print('  Client PASS requires mtc_net_done=1, mtc_net_passed=1, mtc_net_result=0,')
    print('  credential, CertificateVerify, Finished, exact group and encrypted data checks.')
    field('Detailed procedure', ROOT / 'docs/mtc-network-step.md')


def launch_mtc_network(scenario, args, bridge, lock):
    landmark = scenario[1] == 'mtc-landmark'
    if landmark:
        section('MTC LANDMARK - real TLS network test, firmware mode 13')
        field('Project to build', ROOT / 'firmware/wolfSSL_TLS13')
        print('  First validate mode 12: mtc_tl_passed=1, mtc_tl_result=0.')
        print('  Build Release and flash mode 13; use live host UTC and matching key.')
        print('  Exact request caID.2.1.1 and selection caID.1.1.1 are required.')
        field('Detailed procedure', ROOT / 'docs/mtc-landmark-tls-step.md')
    else:
        mtc_network_instructions()
    group = scenario[2]
    required = 'MTC_NETWORK_P256' if group == 'P-256' else 'MTC_NETWORK_HYBRID'
    print('  Selected group: ' + group)
    function = 'mtc_network_landmark_fixture_run' if landmark else 'mtc_network_fixture_run'
    print('  Required call: ' + function + '(&hlpuart1, ' + required + ');')
    gate = 'mode-12 PASS, build/flash mode 13' if landmark else 'mode-8 PASS, build/flash mode 9'
    if ask('  After ' + gate + '. [Enter] Continue / [b] Back: ').lower() == 'b':
        return
    profile = 'landmark' if landmark else 'standalone'
    public = ROOT / ('host/mtc_network_landmark' if landmark else 'host/mtc_network')
    manifest = json.loads((public / 'manifest.json').read_text())
    key = find_matching_source_key(manifest)
    if key is not None:
        field('Matching source-snapshot key', key)
        print('  Its public SPKI matches the selected MTC certificate.')
    else:
        entered = ask('  Matching local server key path (no quotes), or b to go back: ')
        if entered.lower() == 'b':
            return
        key = Path(entered).expanduser()
    default = ROOT / 'firmware/wolfSSL_TLS13/Release/wolfSSL_TLS13.elf'
    selected = ask('  ELF flashed [Enter = repository Release], or path: ')
    elf = Path(selected).expanduser() if selected else default
    if not key.is_file() or not elf.is_file():
        print('  Key and ELF must exist. No new server was started.')
        return
    command = [sys.executable, str(ROOT / 'host/mtc_network_run.py'),
               '--group', group, '--elf', str(elf.resolve()),
               '--server-key', str(key.resolve()),
               '--board-wait', str(args.board_wait), '--baud', str(args.baud),
               '--attempt-timeout', str(args.attempt_timeout), '--run',
               '--profile', profile,
               '--mode12-verified' if landmark else '--mode8-verified']
    for option, value in (('--image', args.image), ('--results', args.results), ('--port', args.port)):
        if value is not None:
            command += [option, str(value)]
    if args.verbose:
        command.append('--verbose')
    bridge.stop()
    lock.close()
    # Replace the menu only after releasing its bridge and shared checkout lock.
    try:
        os.execv(sys.executable, command)
    except OSError as exc:
        print('  Could not start the MTC launcher: ' + str(exc))
        raise SystemExit(1) from None


def mtc_tls_instructions():
    section('MTC TLS ADAPTER - offline STM32 contract test')
    field('Project to build', ROOT / 'firmware/wolfSSL_TLS13')
    print('  Refresh; set #define LAB_RUN_TLS13 8 in Core/Src/main.c.')
    print('  tls_verify_case is unused. Clean and build Release, then flash manually.')
    print('  Break at __NOP() immediately after test_mtc_tls_run(). Reset/resume once.')
    print('  No host process, Docker, UART bridge or Enter confirmation is needed.')
    print('  Expected debugger results only; do not assign these values:')
    for label, value in (('mtc_tls_done', 1), ('mtc_tls_passed', 1),
                         ('mtc_tls_result', 0), ('mtc_tls_checks', 316),
                         ('mtc_tls_failures', 0), ('mtc_tls_first_failure', 0),
                         ('mtc_tls_credential_result', 0), ('mtc_cred_checks', 1593),
                         ('mtc_cred_passed', 1), ('mtc_auth_passed', 1),
                         ('mtc_codec_passed', 1), ('mtc_selftest_passed', 1)):
        print(f'    {label:<30} = {value}')
    print('  On failure save mtc_tls_first_failure, mtc_tls_failure_case,')
    print('  mtc_tls_expected and mtc_tls_actual before resetting.')
    print('  This checks adapter entry points and the imported key, not a real TLS handshake.')
    print('  Firmware mode 8 is offline; numbered menu scenario 8 uses hybrid network mode 9.')
    field('Detailed procedure', ROOT / 'docs/mtc-tls-step.md')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phases-help', action='store_true',
                        help='show functional validation and reproduction phases without serial or Docker')
    parser.add_argument('--mtc-landmark-tls-help', action='store_true',
                        help='show landmark TLS modes 12/13 without serial or Docker')
    parser.add_argument('--mtc-landmark-credential-help', action='store_true',
                        help='show complete offline landmark credential instructions')
    parser.add_argument('--mtc-landmark-help', action='store_true',
                        help='show offline landmark store instructions without serial or Docker')
    parser.add_argument('--mtc-network-help', action='store_true',
                        help='show standalone network instructions without serial or Docker')
    parser.add_argument('--mtc-tls-help', action='store_true',
                        help='show offline TLS adapter instructions without serial or Docker')
    parser.add_argument('--mtc-credential-help', action='store_true',
                        help='show offline complete-credential instructions without serial or Docker')
    parser.add_argument('--mtc-auth-help', action='store_true',
                        help='show offline CA/cosignature instructions without serial or Docker')
    parser.add_argument('--mtc-codec-help', action='store_true',
                        help='show offline proof/entry codec instructions without serial or Docker')
    parser.add_argument('--mtc-merkle-help', action='store_true',
                        help='show the offline MTC test procedure without opening serial or Docker')
    parser.add_argument('--verbose', action='store_true',
                        help='show full server output during runs; bridge output always stays in its log')
    parser.add_argument('--port', help='explicit ST-LINK VCP path, for example /dev/cu.usbmodem103')
    parser.add_argument('--baud', type=int, default=115200)
    parser.add_argument('--board-wait', type=float, default=60)
    parser.add_argument('--attempt-timeout', type=float, default=300)
    parser.add_argument('--image', help='existing Docker image/tag; otherwise use the saved image ID')
    parser.add_argument('--fixtures', type=Path)
    parser.add_argument('--results', type=Path)
    args = parser.parse_args()
    if args.phases_help:
        phase_instructions()
        return 0
    if args.mtc_landmark_tls_help:
        mtc_landmark_tls_instructions()
        return 0
    if args.mtc_landmark_credential_help:
        mtc_landmark_credential_instructions()
        return 0
    if args.mtc_landmark_help:
        mtc_landmark_instructions()
        return 0
    if args.mtc_network_help:
        mtc_network_instructions()
        return 0
    if args.mtc_tls_help:
        mtc_tls_instructions()
        return 0
    if args.mtc_credential_help:
        mtc_credential_instructions()
        return 0
    if args.mtc_auth_help:
        mtc_auth_instructions()
        return 0
    if args.mtc_codec_help:
        mtc_codec_instructions()
        return 0
    if args.mtc_merkle_help:
        mtc_merkle_instructions()
        return 0
    if (not math.isfinite(args.board_wait) or not math.isfinite(args.attempt_timeout) or
            args.board_wait <= 0 or args.attempt_timeout <= 0 or args.baud <= 0):
        parser.error('waits must be finite and positive; baud must be positive')
    if args.fixtures:
        args.fixtures = args.fixtures.expanduser().resolve()
    if args.results:
        args.results = args.results.expanduser().resolve()
    try:
        from serial.tools import list_ports
    except ImportError:
        parser.error('Activate the Python environment containing pyserial; no packages were installed')
    artifacts = ROOT / 'artifacts'
    artifacts.mkdir(exist_ok=True)
    lock = (artifacts / 'scenario-menu.lock').open('a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        parser.error('Another scenario menu is already running for this checkout')
    session = artifacts / 'menu' / (datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:6])
    session.mkdir(parents=True)
    bridge = Bridge(session, args)

    def interrupt(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    try:
        print('Close any separately launched UART bridge or serial monitor first.')
        port = wait_for_board(args, list_ports)
        if port is None or not bridge.start(port):
            return 1
        while True:
            section('STM32 TLS LAB - SCENARIOS')
            field('Serial port', bridge.port or 'Not selected')
            field('Bridge', bridge.last_status)
            print('\n  FUNCTIONAL TESTS')
            for number, scenario in enumerate(SCENARIOS[:6], 1):
                print(f'    {number:2}  {scenario[0]}')
            print('\n  MTC STANDALONE')
            for number, scenario in enumerate(SCENARIOS[6:8], 7):
                print(f'    {number:2}  {scenario[0]}')
            print('\n  MTC LANDMARK')
            for number, scenario in enumerate(SCENARIOS[8:], 9):
                print(f'    {number:2}  {scenario[0].split(" [", 1)[0]}')
            print('\n  TOOLS')
            print('     h  Show functional validation record and phase instructions')
            print('     u  Landmark TLS adapter/network - modes 12/13 instructions')
            print('     v  Complete landmark credential - offline board test instructions')
            print('     l  Landmark store/membership - offline board test instructions')
            print('     t  MTC TLS adapter - offline board test instructions')
            print('     c  Complete standalone credential - offline board test instructions')
            print('     a  MTC CA/cosignatures - offline board test instructions')
            print('     p  MTC proof/entry codec - offline board test instructions')
            print('     m  MTC Merkle core - offline board test instructions')
            print('     b  Show recent bridge messages')
            print('     r  Reconnect the board/bridge')
            print('     e  Energy measurement prerequisites')
            print('     q  Quit and stop menu-owned processes')
            choice = ask('\n  Scenario or tool > ').lower()
            if choice == 'q':
                break
            if choice == 'b':
                section('RECENT BRIDGE MESSAGES')
                if bridge.log_path is not None and bridge.log_path.is_file():
                    for line in bridge.log_path.read_text().splitlines()[-15:]:
                        print('  ' + line)
                    print('\n  Full log: ' + str(bridge.log_path))
                ask('\n  [Enter] Return to scenarios: ')
            elif choice in ('7', '8', '9', '10'):
                launch_mtc_network(SCENARIOS[int(choice)-1], args, bridge, lock)
            elif choice == 'h':
                phase_instructions()
                ask('\n  [Enter] Return to scenarios: ')
            elif choice == 'u':
                bridge.stop()
                mtc_landmark_tls_instructions()
                print('  Bridge stopped for instructions; q to exit, r to reconnect.')
                ask('\n  [Enter] Return to scenarios: ')
            elif choice == 'v':
                bridge.stop()
                mtc_landmark_credential_instructions()
                print('  Bridge stopped for the offline test; q to exit, r to reconnect.')
                ask('\n  [Enter] Return to scenarios: ')
            elif choice == 'l':
                bridge.stop()
                mtc_landmark_instructions()
                print('  Bridge stopped for the offline test; q to exit, r to reconnect.')
                ask('\n  [Enter] Return to scenarios: ')
            elif choice == 't':
                bridge.stop()
                mtc_tls_instructions()
                print('  Bridge stopped for the offline test; q to exit, r to reconnect.')
                ask('\n  [Enter] Return to scenarios: ')
            elif choice == 'c':
                bridge.stop()
                mtc_credential_instructions()
                print('  Bridge stopped for the offline test; q to exit, r to reconnect.')
                ask('\n  [Enter] Return to scenarios: ')
            elif choice == 'a':
                bridge.stop()
                mtc_auth_instructions()
                print('  Bridge stopped for the offline test; q to exit, r to reconnect.')
                ask('\n  [Enter] Return to scenarios: ')
            elif choice == 'p':
                bridge.stop()
                mtc_codec_instructions()
                print('  Bridge stopped for the offline test; q to exit, r to reconnect.')
                ask('\n  [Enter] Return to scenarios: ')
            elif choice == 'm':
                bridge.stop()
                mtc_merkle_instructions()
                print('  Bridge stopped for the offline test; q to exit, r to reconnect.')
                ask('\n  [Enter] Return to scenarios: ')
            elif choice == 'e':
                print('Required before campaigns: external acquisition, GPIO phase markers,')
                print('sample IDs, observed authentication/group, and controlled reset/debugger conditions.')
                print('This menu records functional evidence only; it acquires no timing or energy samples.')
            elif choice == 'r':
                bridge.stop()
                if not bridge.ensure(list_ports):
                    print('Bridge unavailable; select r to retry before running a scenario.')
            elif choice.isdigit() and 1 <= int(choice) <= len(SCENARIOS):
                try:
                    run_scenario(SCENARIOS[int(choice) - 1], args, session, bridge, list_ports)
                except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
                    print('Scenario setup/execution error: ' + str(exc))
                    print('No client PASS is inferred. Review the saved logs before retrying.')
            else:
                print('Invalid selection.')
    except (KeyboardInterrupt, EOFError):
        print('\nStopping menu-owned processes.')
    finally:
        bridge.stop()
        lock.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
