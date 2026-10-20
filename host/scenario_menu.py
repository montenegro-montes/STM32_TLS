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

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = [
    ('Classical X.509: valid', 'x509', 'P-256', 'valid', 'TLS_VERIFY_VALID', 0),
    ('Classical X.509: untrusted CA', 'x509', 'P-256', 'wrong-ca', 'TLS_VERIFY_WRONG_CA', 1),
    ('Classical X.509: wrong hostname', 'x509', 'P-256', 'wrong-name', 'TLS_VERIFY_WRONG_NAME', 2),
    ('Classical X.509: expired', 'x509', 'P-256', 'expired', 'TLS_VERIFY_EXPIRED', 3),
    ('Classical X.509: not yet valid', 'x509', 'P-256', 'future', 'TLS_VERIFY_FUTURE', 4),
    ('Hybrid X.509: valid', 'x509', 'SecP256r1MLKEM768', 'valid', None, None),
    ('MTC standalone / P-256 [not implemented on STM32]', 'mtc-standalone', 'P-256', 'valid', None, None),
    ('MTC standalone / hybrid [not implemented on STM32]', 'mtc-standalone', 'SecP256r1MLKEM768', 'valid', None, None),
    ('MTC landmark / P-256 [not implemented on STM32]', 'mtc-landmark', 'P-256', 'valid', None, None),
    ('MTC landmark / hybrid [not implemented on STM32]', 'mtc-landmark', 'SecP256r1MLKEM768', 'valid', None, None),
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

    def start(self, port):
        self.stop()
        self.port = port
        self.last_status = 'Starting'
        with self.state_lock:
            self.state = {'serial_ready': False, 'boot_id': None, 'boot_monotonic': None}
        ready = threading.Event()
        self.log_path = self.session / f'bridge-{time.time_ns()}.log'
        log_path = self.log_path
        command = [sys.executable, '-u', str(ROOT / 'host/uart_tcp_bridge.py'),
                   '--port', port, '--baud', str(self.args.baud),
                   '--host', '127.0.0.1', '--tcp-port', '4443',
                   '--session-gate', str(self.control.path)]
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
        print('  NOT AVAILABLE: this MTC client path is not implemented on STM32.')
        print('  Required: client implementation, authenticated trust, matching fixtures.')
        print('  No server will be started.')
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
    record = {'attempt_id': attempt_id, 'attempt_index': index,
              'started_utc': datetime.now(timezone.utc).isoformat(),
              'started_monotonic': time.monotonic(), 'command': command,
              'outcome': 'starting', 'server_exit_code': None,
              'confirmed_boot_id': None, 'client_verdict': None}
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
        process = subprocess.Popen(command, cwd=ROOT, start_new_session=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, errors='replace')
        reader = threading.Thread(target=read_server, args=(process,), daemon=True)
        reader.start()
        while True:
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
                                'host/session_control.py', 'host/prepare_run.py')}}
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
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
            print('\n  PLANNED - MTC client not implemented')
            for number, scenario in enumerate(SCENARIOS[6:], 7):
                print(f'    {number:2}  {scenario[0].split(" [", 1)[0]}')
            print('\n  TOOLS')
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
