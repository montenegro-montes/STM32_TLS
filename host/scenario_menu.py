#!/usr/bin/env python3
"""Interactive scenarios; preserve the board's self-report separately from server status."""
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
import signal
import subprocess
import sys
import threading
import time
import uuid

from prepare_run import atomic_text, find_elf_candidates
from session_control import SessionControl
from landmark_phase_help import phase_instructions, mtc_landmark_credential_instructions, mtc_landmark_tls_instructions
from evidence import PacketCapture, stamp, snapshot_attempt
from mtc_key_lookup import find_matching_source_key
from uart_frames import trace_complete
from pcap_audit import audit_pcap, audit_pcap_reconnect
from x509_fixture_manager import ensure_suite
from pcap_layout import capture_directory, index_legacy_pcaps, link_attempt_keylog
from artifact_reset import artifact_entries, clear_artifacts
from docker_preflight import require_local_image
from gpio_sync import PowerStart
from board_reset import BoardReset
from stlink_ports import board_uart_candidates
from campaign_protocol import CAPABILITY as CAMPAIGN_CAPABILITY

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = [
    ('Classical X.509: valid', 'x509', 'P-256', 'valid', 'TLS_VERIFY_VALID', 0),
    ('Classical X.509: untrusted CA', 'x509', 'P-256', 'wrong-ca', 'TLS_VERIFY_WRONG_CA', 1),
    ('Classical X.509: wrong hostname', 'x509', 'P-256', 'wrong-name', 'TLS_VERIFY_WRONG_NAME', 2),
    ('Classical X.509: expired', 'x509', 'P-256', 'expired', 'TLS_VERIFY_EXPIRED', 3),
    ('Classical X.509: not yet valid', 'x509', 'P-256', 'future', 'TLS_VERIFY_FUTURE', 4),
    ('Hybrid X.509: valid', 'x509', 'SecP256r1MLKEM768', 'valid', None, None),
    ('MTC standalone / P-256', 'mtc-standalone', 'P-256', 'valid', None, None),
    ('MTC standalone / hybrid', 'mtc-standalone', 'SecP256r1MLKEM768', 'valid', None, None),
    ('MTC landmark / P-256', 'mtc-landmark', 'P-256', 'valid', None, None),
    ('MTC landmark / hybrid', 'mtc-landmark', 'SecP256r1MLKEM768', 'valid', None, None),
    ('Classical X.509 / X25519MLKEM768', 'x509', 'X25519MLKEM768', 'valid', None, None),
    ('MTC A4 direct Standalone / X25519MLKEM768', 'mtc-standalone', 'X25519MLKEM768', 'valid', None, None),
    ('MTC landmark / X25519MLKEM768', 'mtc-landmark', 'X25519MLKEM768', 'valid', None, None),
    ('Historical configured Landmark absence / X25519MLKEM768', 'mtc-landmark-unavailable', 'X25519MLKEM768', 'valid', None, None),
    ('MTC recovery, two connections / X25519MLKEM768', 'mtc-reconnect', 'X25519MLKEM768', 'valid', None, None),
    ('MTC A2 coverage, two connections / X25519MLKEM768', 'mtc-coverage-reconnect', 'X25519MLKEM768', 'valid', None, None),
    ('MTC A1.1 expired local Landmark / X25519MLKEM768', 'mtc-landmark-expired', 'X25519MLKEM768', 'valid', None, None),
    ('MTC A1.2 corrupted local Landmark / X25519MLKEM768', 'mtc-landmark-corrupted', 'X25519MLKEM768', 'valid', None, None),
]


def section(title):
    print('\n' + '=' * 72)
    print('  ' + title)
    print('=' * 72)


def field(label, value):
    print(f'  {label:<18} {value}')


def expected_client_state(scenario):
    section('CLIENT CHECKS - UART report or debugger fallback')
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
    print('\n  TARGET WALL TIMING - debugger fallback for the phase counters:')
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
                # USB metadata only: never send instrument commands to discover the board.
                candidates = board_uart_candidates(ports, getattr(args, 'startup_usb_roles', {}))
                separate = [p for p in candidates if p.pid != 0x3757]
                matches = separate or candidates
            if matches:
                if len(matches) == 1:
                    return matches[0].device
                print('Multiple board UART ports found (meter PWR ports excluded):')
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

    def allow_one_session(self, attempt_id, boot_id, deadline, allow_retry=False):
        self.control.issue(attempt_id, boot_id, deadline, allow_retry=allow_retry)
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
        if getattr(self.args, 'runtime_control', None):
            command += ['--runtime-control', str(self.args.runtime_control)]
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
                            elif name == 'runtime_ready':
                                self.state.update(runtime_ready_id=item['ready_id'],
                                                  runtime_capabilities=item['capabilities'],
                                                  runtime_ready_monotonic=item['monotonic'],
                                                  runtime_energy_marker=item['energy_marker'],
                                                  uart_baud_confirmed=item.get('uart_baud'),
                                                  runtime_baud_error=None,
                                                  runtime_selected=None,
                                                  runtime_probe_ack=None,
                                                  boot_id=None, boot_monotonic=None)
                                self.last_status = 'Runtime firmware ready; waiting for TLS selection'
                            elif name == 'runtime_selected':
                                self.state['runtime_selected'] = dict(item)
                                self.last_status = 'TLS option acknowledged; waiting for TLS boot'
                            elif name == 'runtime_baud_error':
                                self.state['runtime_baud_error'] = item['reason']
                                self.last_status = 'UART baud negotiation failed: ' + item['reason']
                            elif name == 'runtime_probe_ack':
                                self.state['runtime_probe_ack'] = dict(item)
                            elif name == 'campaign_ack':
                                self.state['campaign_ack'] = dict(item)
                            elif name == 'campaign_next':
                                self.state['campaign_next'] = dict(item)
                            elif name == 'campaign_done':
                                self.state['campaign_done'] = dict(item)
                            elif name == 'uart_status':
                                self.state.update(uart_rx_bytes=item['rx_bytes'],
                                                  uart_rx_frames=item['rx_frames'],
                                                  uart_framing_errors=item['framing_errors'],
                                                  runtime_state=item['runtime_state'])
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
    print('  For measurement, disable all breakpoints and let the board run through.')
    print('  For a functional debugger check, keep only the final test breakpoint.')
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


def associate_client_report(record, scenario):
    retry_events = [event for event in record['bridge_events']
                    if event.get('event') == 'retry_rearmed' and
                    event.get('previous_boot_id') == record['confirmed_boot_id']]
    if scenario is not None and scenario[1] in ('mtc-reconnect','mtc-coverage-reconnect'):
        if len(retry_events) != 1:
            record['client_report_error'] = 'Expected exactly one bounded retry'
            return
        report_boot = retry_events[0]['next_boot_id']
        record['retry_boot_id'] = report_boot
    else:
        report_boot = record['confirmed_boot_id']
    reports = [event['report'] for event in record['bridge_events']
               if event.get('event') == 'client_report' and
               event['report'].get('boot_id') == report_boot]
    if not reports:
        return
    if len(reports) != 1:
        record['client_report_error'] = f'Duplicate UART reports for confirmed boot: {len(reports)}'
        return
    if scenario is None:
        record['client_report_error'] = 'Missing scenario context for UART report association'
        return
    expected_mode = {'x509': 2, 'mtc-standalone': 9,
                     'mtc-landmark': 13, 'mtc-landmark-unavailable': 16, 'mtc-reconnect': 17,
                     'mtc-coverage-reconnect': 18,
                     'mtc-landmark-expired': 19, 'mtc-landmark-corrupted': 20}.get(scenario[1])
    if scenario[1] == 'x509' and scenario[2] in ('SecP256r1MLKEM768', 'X25519MLKEM768'):
        expected_mode = 3
    expected_group = {'P-256': 1, 'SecP256r1MLKEM768': 2, 'X25519MLKEM768': 3}[scenario[2]]
    expected_case = scenario[5] if scenario[5] is not None else 255
    report = reports[0]
    mismatches = [f'{field}: expected {expected}, got {report.get(field)}'
                  for field, expected in (('mode', expected_mode),
                                          ('group', expected_group),
                                          ('scenario', expected_case))
                  if report.get(field) != expected]
    if mismatches:
        record['client_report_error'] = 'UART report mismatch: ' + '; '.join(mismatches)
        return
    diagnostics = [event['report'] for event in record['bridge_events']
                   if event.get('event') == 'client_uart_diagnostics' and
                   event.get('attempt_id') == record['attempt_id'] and
                   event.get('report', {}).get('boot_id') == report['boot_id'] and
                   event.get('report', {}).get('session_id') == report['session_id']]
    record['uart_diagnostics'] = (dict(status='AVAILABLE', **diagnostics[0])
                                  if len(diagnostics) == 1 else
                                  dict(status='UNAVAILABLE' if diagnostics else 'NOT_REPORTED',
                                       reason='Duplicate reports' if diagnostics else 'No matching UART snapshot'))
    record['client_verdict'] = report
    record['target_trace'] = report['points']
    record['target_trace_complete'] = trace_complete(report)
    from client_metrics import assemble_metrics
    try:
        record['client_metrics'] = assemble_metrics(report, [event['fragment']
            for event in record['bridge_events'] if event.get('event') == 'client_metrics'])
    except (ValueError, KeyError, TypeError) as exc:
        record['client_metrics'] = dict(status='UNAVAILABLE', reason=str(exc), spans=[])


def execute_attempt(command, name, attempt_id, index, args, session, bridge, results, scenario=None, preparation=None,
                    proxy_ready=None):
    log_path = session / (attempt_id + '-console.log')
    record_path = session / (attempt_id + '-host.json')
    session.chmod(0o700)
    campaign = getattr(args, 'campaign', None)
    capture_campaign_id = campaign['campaign_id'] if campaign is not None else None
    if capture_campaign_id is not None:
        capture_dir = capture_directory(ROOT / 'artifacts', capture_campaign_id,
                                        getattr(args, 'campaign_artifact_label', None))
    else:
        capture_dir, _ = index_legacy_pcaps(ROOT / 'artifacts')
    capture = PacketCapture(capture_dir, attempt_id)
    record = {'attempt_id': attempt_id, 'attempt_index': index,
              'started_utc': datetime.now(timezone.utc).isoformat(),
              'started_monotonic': time.monotonic(), 'command': command,
              'outcome': 'starting', 'server_exit_code': None,
              'confirmed_boot_id': None, 'client_verdict': None,
              'started_clock': stamp(), 'target_compute_time_ns': None,
              'target_phase_timing': None,
              'bridge_evidence': str(bridge.evidence_dir) if bridge.evidence_dir else None,
              'uart_baud_requested': getattr(args, 'baud', 115200)}
    if preparation is not None:
        record.update(signature_preparation=dict(preparation),
                      signature_profile=preparation.get('signature'),
                      x509_depth=preparation.get('x509_depth'),
                      x509_omit_intermediate=preparation.get('x509_omit_intermediate'))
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

    runtime_choice = getattr(args, 'runtime_choice', None)
    campaign_mode = getattr(args, 'campaign', None) is not None
    power_capture = getattr(args, 'runtime_power_capture', None)
    power_start = PowerStart(power_capture, getattr(args, 'sync_gpio', False), attempt_id, deadline)
    board_reset = BoardReset(power_capture, automatic=(runtime_choice is not None and
                             getattr(args, 'auto_reset', False)))
    if campaign_mode:
        warmups = getattr(args, 'warmups', campaign.get('warmups', 0))
        if index <= warmups:
            section(f'WARMUP {index}/{warmups}')
        else:
            section(f'MEASURED {index - warmups}/{campaign.get("handshakes", getattr(args, "handshakes", "?"))}')
    else:
        title = ('runtime selection after reset' if runtime_choice is not None
                 else 'fresh server, explicit reset and permission')
        section(f'ATTEMPT {index} - {title}')
    field('Attempt ID', attempt_id)
    limit_scope = ('including firmware readiness and setup' if campaign_mode else
                   'including board reset and setup' if runtime_choice is not None else
                   'including your confirmation')
    field('Total limit', f'{args.attempt_timeout:g} seconds, {limit_scope}')
    field('Full server log', log_path)
    field('PCAP', capture.path)
    ready_at = None
    old_boot = None
    granted = False
    eof = False
    report_deadline = None
    selection_sent = False
    campaign_sent = False
    next_runtime_diagnostic = None
    try:
        capture.start()
        process = subprocess.Popen(command, cwd=ROOT, start_new_session=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, errors='replace')
        reader = threading.Thread(target=read_server, args=(process,), daemon=True)
        reader.start()
        while True:
            capture.check()
            campaign_capture = getattr(args, 'campaign_capture_controller', None)
            if campaign_capture is not None:
                campaign_capture.check()
            if power_capture is not None and selection_sent:
                power_capture.check()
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
                    if not (runtime_choice is not None and
                            (line.strip() == 'ACCEPT' or line.strip().startswith('LISTENING '))):
                        server_event(line)
                text = line.strip()
                if ready_at is None and (text == 'ACCEPT' or text.startswith('LISTENING ')):
                    ready_at = observed
                    old_boot = bridge.snapshot()['boot_id']
                    record['server_ready_monotonic'] = ready_at
                    if proxy_ready is not None:
                        record['proxy_readiness'] = proxy_ready()
                    if runtime_choice is not None:
                        next_runtime_diagnostic = observed + 10
                        if campaign_mode:
                            print('\n  SERVER READY. Waiting for campaign firmware READY; no reset between campaigns.')
                        elif board_reset.automatic:
                            print('\n  SERVER READY. Automatic target reset will precede acquisition.')
                        else:
                            print('\n  SERVER READY. Waiting for runtime firmware. RESET the board if needed.')
                        print('  Selection and TLS permission follow automatically; no debugger or Enter.')
                    else:
                        print('\n  1. RESET the board once and let it RUN without breakpoints for timing.')
                        print('  2. Press Enter here after the new boot starts.')
                        print('  Resume alone at the previous final breakpoint is insufficient.')
                        print('  [Enter] Confirm reset / [b] Cancel remaining attempts: ', end='', flush=True)
            if process.poll() is not None and eof:
                if granted and report_deadline is None:
                    # Up to 1024 RAM spans follow TLS: ~3.3 s at 115200 baud,
                    # outside the measured windows. This is a maximum wait,
                    # not a fixed sleep; the v1 verdict terminates it sooner.
                    report_deadline = min(deadline, time.monotonic() + 8.0)
                if (granted and time.monotonic() < report_deadline and
                    not any(e.get('event') == 'client_report'
                            for e in bridge.attempt_events(attempt_id))):
                    time.sleep(0.05)
                    continue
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
            if state.get('runtime_baud_error'):
                record['outcome'] = 'uart_baud_negotiation_failed'
                record['error'] = state['runtime_baud_error']
                print('\n  UART baud negotiation failed: ' + record['error'])
                break
            errors = [e for e in bridge.attempt_events(attempt_id) if e.get('event') == 'attempt_error']
            if errors:
                record['outcome'] = 'transport_error'
                record['transport_error'] = errors[-1].get('reason')
                print('\n  Transport error: ' + str(record['transport_error']))
                break
            requested_campaign = getattr(args, 'campaign', None)
            if requested_campaign is not None:
                with bridge.state_lock:
                    rejected = [e for e in bridge.events if e.get('event')=='campaign_rejected' and
                                e.get('campaign_id')==requested_campaign['campaign_id']]
                if rejected:
                    record.update(outcome='campaign_rejected', error='Campaign rejected: '+str(rejected[-1]))
                    break
            completed_target_attempt = any(e.get('event') in ('client_report','campaign_result')
                                           for e in bridge.attempt_events(attempt_id))
            valid_retry_boot = bool(scenario and scenario[1] in ('mtc-reconnect','mtc-coverage-reconnect') and
                any(e.get('event')=='retry_rearmed' and
                    e.get('next_boot_id')==state['boot_id'] for e in
                    bridge.attempt_events(attempt_id)))
            if (granted and state['boot_id'] != record['confirmed_boot_id'] and
                    not valid_retry_boot and not completed_target_attempt):
                if scenario and scenario[1] in ('mtc-reconnect','mtc-coverage-reconnect') and state['boot_id'] is None:
                    record['outcome'] = 'runtime_ready_before_second_tls'
                    print('\n  Firmware returned to runtime READY before the second TLS session.')
                else:
                    record['outcome'] = 'unexpected_reset'
                    print('\n  New boot during an active attempt. The attempt is invalidated.')
                break
            if ready_at is not None and not granted and runtime_choice is not None:
                state = bridge.snapshot()
                reset_ready = board_reset.advance(state)
                record['board_reset'] = dict(board_reset.info)
                if not reset_ready:
                    time.sleep(0.05)
                    continue
                nonce = state.get('runtime_ready_id')
                if not nonce and time.monotonic() >= next_runtime_diagnostic:
                    next_runtime_diagnostic = time.monotonic() + 15
                    diagnostic = {name: state.get(name) for name in
                                  ('uart_rx_bytes', 'uart_rx_frames', 'uart_framing_errors', 'runtime_state')}
                    diagnostic['observed_monotonic'] = time.monotonic()
                    record.setdefault('runtime_wait_diagnostics', []).append(diagnostic)
                    print('\n  Waiting for mode-14 READY on ' + str(bridge.port))
                    received = state.get('uart_rx_bytes')
                    if received == 0:
                        print('  UART RX: 0 bytes. An open ST-LINK port does not prove the MCU is running.')
                        print('  Check target power/selector, target reset, disconnected debugger and UART routing.')
                        if campaign_mode:
                            print('  If VOUT powers the target, use the menu VOUT option or enable it in CubeMonitor-Power.')
                            print('  Flash the campaign firmware once and run it without debugger breakpoints.')
                    elif received is None:
                        print('  UART status is not available from the bridge yet; inspect its log.')
                    else:
                        print('  UART RX: ' + str(received) + ' bytes; valid frames: ' +
                              str(state.get('uart_rx_frames')) + '; framing errors: ' +
                              str(state.get('uart_framing_errors')))
                        print('  Bytes arrived but no mode-14 READY was accepted. Check baud and flashed firmware.')
                    print('  Capture mode is recorded in campaign.json. Ctrl+C stops this attempt and preserves its logs.'
                          if campaign_mode else
                          '  Meter acquisition has not started. Ctrl+C stops this attempt and preserves its logs.')
                if nonce and not selection_sent:
                    if state.get('uart_baud_confirmed', 115200) != getattr(args, 'baud', 115200):
                        raise ValueError('Board and bridge UART baud do not match; TLS selection refused')
                    record['uart_baud_confirmed'] = getattr(args, 'baud', 115200)
                    if not state.get('runtime_capabilities', 0) & (0x8000 if runtime_choice >= 11 else (1 << (runtime_choice - 1))):
                        raise ValueError('Selected TLS option is unavailable in the flashed runtime firmware')
                    campaign = getattr(args, 'campaign', None)
                    if campaign is not None:
                        if 'signature' in campaign and not state.get('runtime_capabilities',0)&0x0800:
                            raise ValueError('Firmware lacks signature-profile selection; refresh, rebuild and flash the new firmware')
                        if not state.get('runtime_capabilities', 0) & CAMPAIGN_CAPABILITY:
                            raise ValueError('Firmware lacks campaign support; build/flash updated mode 14 once')
                        if campaign['marker'] and not state.get('runtime_energy_marker', False):
                            raise ValueError('PF13 marker is unavailable/reserved; inspect pin configuration or use --no-marker')
                        if args.campaign_index == 0 and not campaign_sent:
                            bridge.runtime_control.issue_campaign(attempt_id, nonce, campaign, deadline)
                            campaign_sent = True
                        ack = state.get('campaign_ack') or {}
                        next_attempt = state.get('campaign_next') or {}
                        if (ack.get('campaign_id') != campaign['campaign_id'] or
                                next_attempt.get('campaign_id') != campaign['campaign_id'] or
                                next_attempt.get('index') != args.campaign_index):
                            time.sleep(0.05)
                            continue
                        bridge.runtime_control.issue_campaign_go(attempt_id, campaign, args.campaign_index, deadline)
                        record.update(runtime_ready_id=nonce, runtime_choice=runtime_choice,
                                      campaign_id=campaign['campaign_id'], campaign_index=args.campaign_index,
                                      campaign_phase=next_attempt['phase'], energy_gpio_enabled=False)
                        selection_sent = True
                        continue
                    can_select = power_start.advance(bridge, state)
                    power_capture = power_start.capture
                    args.runtime_power_capture = power_capture
                    record['gpio_sync'] = dict(power_start.info)
                    if can_select:
                        if time.monotonic() >= deadline:
                            raise ValueError('Attempt expired during meter startup')
                        if power_start.hardware:
                            bridge.runtime_control.issue_selection(attempt_id, nonce, runtime_choice, deadline,
                                                                   hardware_trigger=True)
                        else:
                            bridge.runtime_control.issue_selection(attempt_id, nonce, runtime_choice, deadline)
                        record['runtime_ready_id'] = nonce
                        record['runtime_choice'] = runtime_choice
                        record['energy_gpio_enabled'] = power_start.hardware
                        selection_sent = True
                        print('  Sending TLS option ' + str(runtime_choice) + ' to ready board ' + nonce)
                selected = state.get('runtime_selected')
                if (selection_sent and selected and selected.get('attempt_id') == attempt_id and
                        selected.get('ready_id') == record['runtime_ready_id'] and
                        selected.get('choice') == runtime_choice and state.get('boot_id') and
                        selected.get('hardware_trigger', False) == power_start.hardware and
                        state.get('boot_monotonic') is not None and
                        state['boot_monotonic'] >= selected['monotonic']):
                    bridge.allow_one_session(attempt_id, state['boot_id'], deadline,
                        **({'allow_retry': True} if scenario and scenario[1] in ('mtc-reconnect','mtc-coverage-reconnect') else {}))
                    record['confirmed_boot_id'] = state['boot_id']
                    record['runtime_selection_ack'] = selected
                    record['permission_issued_monotonic'] = time.monotonic()
                    granted = True
                    print('  TLS selection acknowledged; TCP/TIME permitted for boot ' + state['boot_id'])
            if ready_at is not None and not granted and runtime_choice is None:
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
                    bridge.allow_one_session(attempt_id, state['boot_id'], deadline,
                        **({'allow_retry': True} if scenario and scenario[1] in ('mtc-reconnect','mtc-coverage-reconnect') else {}))
                    record['confirmed_boot_id'] = state['boot_id']
                    record['permission_issued_monotonic'] = time.monotonic()
                    granted = True
                    print('\n  TCP PERMITTED for boot ' + state['boot_id'] + '.')
                    print('  Do not reset again. The client will report after cleanup.\n', flush=True)
            else:
                time.sleep(0.05)
    except (KeyboardInterrupt, EOFError):
        record['outcome'] = 'operator_interrupted'
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        record['outcome'] = 'host_error'
        record['error'] = str(exc)
        print('\n  Host error: ' + str(exc))
    finally:
        bridge.pause_sessions()
        if power_capture is not None and power_capture.start_requested:
            try:
                record['power_capture'] = power_capture.stop()
            except Exception as exc:
                # Meter finalization must never prevent container/bridge cleanup.
                record['power_capture_error'] = str(exc)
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
        # A campaign owns the UART across attempts; only its outer cleanup stops it.
        if campaign_mode:
            record['campaign_bridge_evidence'] = record['bridge_evidence']
            record['bridge_kept_open_for_campaign'] = True
            if record['bridge_evidence']:
                try:
                    frozen = snapshot_attempt(record['bridge_evidence'],
                                              session / (attempt_id + '-evidence'), attempt_id)
                    record['bridge_evidence'] = str(frozen)
                except (OSError, ValueError) as exc:
                    record['bridge_snapshot_error'] = str(exc)
                    record['bridge_evidence'] = None
        else:
            # Legacy attempts own their bridge and include its final teardown.
            bridge.stop()
        evidence_manifest = (Path(record['bridge_evidence']) / 'manifest.json'
                             if record['bridge_evidence'] else None)
        record['bridge_evidence_finalized'] = bool(evidence_manifest and evidence_manifest.is_file())
        if capture.status['ready'] and capture.process is not None and capture.process.poll() is None:
            # Allow the BPF/libpcap read timeout to deliver the final small TLS records.
            time.sleep(1.5)
        record['pcap'] = capture.stop()
        if record['bridge_evidence_finalized'] and record['pcap']['complete']:
            auditor = audit_pcap_reconnect if scenario and scenario[1] in ('mtc-reconnect','mtc-coverage-reconnect') else audit_pcap
            record['pcap']['byte_audit'] = auditor(
                record['pcap']['path'], record['bridge_evidence'], attempt_id)
        if (record['pcap']['complete'] and
            record['pcap'].get('byte_audit', {}).get('status') not in
                (('matched', 'matched_with_aborted_tail') if scenario and
                 scenario[1] in ('mtc-reconnect','mtc-coverage-reconnect') else ('matched',))):
            record['pcap']['complete'] = False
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
        associate_client_report(record, scenario)
        metrics = record.get('client_metrics') or {}
        closed = [e for e in record['bridge_events'] if e.get('event')=='closed' and
                  e.get('session_id')==(record.get('client_verdict') or {}).get('session_id')]
        if metrics.get('status')=='AVAILABLE' and len(closed)==1:
            up,down=closed[0].get('tls_bytes_up'),closed[0].get('tls_bytes_down')
            sent,received=metrics.get('tls_bytes_sent'),metrics.get('tls_bytes_received')
            record['mcu_transport_audit']=dict(
                status='matched' if (sent,received)==(up,down) else 'difference',
                callback_sent=sent,callback_received=received,bridge_up=up,bridge_down=down,
                scope='Positive callback returns vs bridge TCP totals; framing/control excluded',
                limitation='A callback return is not peer receipt; bridge-to-UART buffered bytes may remain unread')
        if record['outcome'] == 'server_completed':
            errors = [e for e in record['bridge_events'] if e.get('event') == 'attempt_error']
            if errors:
                record['outcome'] = 'transport_error'
                record['transport_error'] = errors[-1].get('reason')
            elif ((record.get('retry_boot_id') or record['confirmed_boot_id']) !=
                  bridge.snapshot()['boot_id'] and
                  not (campaign_mode and any(e.get('event') == 'campaign_result'
                                             for e in record['bridge_events']))):
                record['outcome'] = 'unexpected_reset'
            elif record['server_exit_code'] != 0:
                record['outcome'] = 'server_error'
        if record['outcome'] != 'server_completed':
            cancelled = True
            record['remaining_attempts_cancelled'] = True
        record['server_results'] = str(results / attempt_id)
        keylog = results / attempt_id / 'attempt-0001' / 'tls-secrets.keylog'
        record['tls_keylog'] = ({'path': str(keylog), 'bytes': keylog.stat().st_size}
                                if keylog.is_file() else None)
        if record['tls_keylog'] and record['tls_keylog']['bytes']:
            try:
                linked = link_attempt_keylog(ROOT / 'artifacts', attempt_id, keylog,
                                             campaign_id=capture_campaign_id,
                                             label=getattr(args, 'campaign_artifact_label', None))
                record['tls_keylog']['pcap_neighbor'] = str(linked)
            except (OSError, ValueError) as exc:
                record['tls_keylog']['index_error'] = str(exc)
        atomic_text(record_path, json.dumps(record, indent=2) + '\n')
    if cancelled:
        print('  Remaining repetitions stopped. Start a new run explicitly to retry.')
    field('Host outcome', record['outcome'])
    field('Server exit code', record['server_exit_code'])
    field('PCAP', record['pcap']['path'])
    audit = record['pcap'].get('byte_audit')
    if audit:
        field('PCAP byte audit', audit['status'])
        if audit['status'] == 'mismatch':
            for connection in audit.get('connections', (audit,)):
                for direction, values in connection['directions'].items():
                    field(direction + ' missing', values['missing_pcap_bytes'])
    if record['tls_keylog'] and record['tls_keylog']['bytes']:
        field('TLS key log', record['tls_keylog'].get('pcap_neighbor',
                                                  record['tls_keylog']['path']))
    verdict = record['client_verdict']
    field('Client verdict', ('SELF-REPORTED PASS' if verdict['passed'] else 'SELF-REPORTED FAIL')
          if verdict else 'NOT EVALUATED - no matching client report')
    if verdict:
        field('Client result code', verdict['result'])
        field('Trace events', len(verdict['points']))
        diagnostic = record.get('uart_diagnostics') or {}
        if diagnostic.get('status') == 'AVAILABLE':
            field('UART first fault', diagnostic['first_fault'])
            field('UART RX overflow', diagnostic['overflow_count'])
            field('UART HAL error mask', hex(diagnostic['hal_error']))
            field('UART RX peak / usable bytes', str(diagnostic['rx_high_water'])+' / '+str(diagnostic['rx_capacity']-1))
            field('UART framing / stale frames', str(diagnostic['framing_errors'])+' / '+str(diagnostic['stale_frames']))
            if diagnostic.get('tau_isr_calls'):
                field('UART RX callback cycles / calls', str(diagnostic['tau_isr_cycles'])+' / '+str(diagnostic['tau_isr_calls']))
            if diagnostic.get('irq_calls'):
                field('Full UART handler cycles / calls', str(diagnostic['irq_body_cycles'])+' / '+str(diagnostic['irq_calls']))
                field('Synthetic IRQ overhead cycles', diagnostic['nvic_overhead_cycles'])
            if diagnostic.get('flash_acr') is not None:
                field('Flash ACR / SCB CCR', hex(diagnostic['flash_acr'])+' / '+hex(diagnostic['scb_ccr']))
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
    fixtures, created = ensure_suite(ROOT, args.fixtures)
    field('X.509 fixtures', fixtures)
    if created:
        print('  Created a new private suite; earlier fixtures were preserved.')
    if not check_fixtures(fixtures, scenario[3]):
        return
    image = args.image or 'mt-tls-lab:local'
    image_id = require_local_image(image)
    text = ask('\n  Repetitions [Enter = 1]: ')
    if text and (not text.isdigit() or int(text) < 1):
        print('Repetitions must be a positive integer.')
        return
    repetitions = int(text or '1')
    if not bridge.ensure(list_ports):
        return
    run_id = f'{scenario[1]}-{scenario[2]}-{scenario[3]}-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:6]
    results = Path(values['STM32_RESULTS'])
    group_path = ROOT / 'artifacts' / 'x509-network' / run_id
    group_path.mkdir(mode=0o700, parents=True, exist_ok=False)
    summary = {'run_id': run_id, 'scenario': scenario[0], 'image_id': image_id,
               'firmware_elf': values['FIRMWARE_ELF'], 'firmware_id': values['FIRMWARE_ID'],
               'flash_confirmed_by_operator_only': True, 'requested_repetitions': repetitions,
               'attempts': [], 'client_verdict': None, 'energy_acquired': False,
               'on_disk_host_source_sha256': {
                   name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                   for name in ('bin/stm32-lab', 'host/scenario_menu.py',
                                'host/uart_tcp_bridge.py', 'host/uart_frames.py',
                                'host/session_control.py', 'host/prepare_run.py', 'host/evidence.py',
                                'host/mtc_key_lookup.py', 'host/pcap_layout.py',
                                'host/x509_fixture_manager.py')}}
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
                                                    args, group_path, bridge, results, scenario)
            except (KeyboardInterrupt, EOFError):
                recorded = group_path / (attempt_id + '-host.json')
                if recorded.is_file():
                    summary['attempts'].append(json.loads(recorded.read_text()))
                summary['interrupted'] = True
                raise
            summary['attempts'].append(record)
            if any(item.get('client_verdict') is not None and
                   not item['client_verdict']['passed'] for item in summary['attempts']):
                summary['client_verdict'] = 'self_reported_fail'
            elif (len(summary['attempts']) == repetitions and
                  all(item.get('client_verdict') is not None and
                      item['client_verdict']['passed'] for item in summary['attempts'])):
                summary['client_verdict'] = 'self_reported_pass'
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


def mtc_network_instructions(profile='standalone', group='P-256'):
    landmark = profile == 'landmark'
    mode = 13 if landmark else 9
    section('MTC ' + profile.upper() + ' - TLS network test')
    field('Project to build', ROOT / 'firmware/wolfSSL_TLS13')
    print('  Set LAB_RUN_TLS13 ' + str(mode) + '; build Release and flash manually.')
    if landmark:
        print('  First validate the offline mode 12 adapter.')
        print('  Exact request caID.2.1.1 and selection caID.1.1.1 are required.')
    else:
        print('  First validate the offline mode 8 adapter.')
    function = 'mtc_network_landmark_fixture_run' if landmark else 'mtc_network_fixture_run'
    required = {'P-256': 'MTC_NETWORK_P256', 'SecP256r1MLKEM768': 'MTC_NETWORK_HYBRID',
                'X25519MLKEM768': 'MTC_NETWORK_X25519_HYBRID'}[group]
    print('  Selected group: ' + group)
    print('  Required call: ' + function + '(&hlpuart1, ' + required + ');')
    print('  The host uses live UTC and requires the matching local server key.')
    print('  At SERVER READY reset once, let the board run, then press Enter.')
    print('  Leave breakpoints disabled for timing; the UART verdict and trace are recorded.')
    print('  Use debugger counters only if UART evidence is missing or incomplete.')
    field('Detailed procedure', ROOT / ('docs/mtc-landmark-tls-step.md' if landmark
                                        else 'docs/mtc-network-step.md'))


def run_mtc_launcher(command, bridge, lock, list_ports):
    bridge.stop()
    fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
    try:
        try:
            result = subprocess.run(command, cwd=ROOT)
        except OSError as exc:
            print('  Could not start the MTC launcher: ' + str(exc))
            result = None
    finally:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError('Another scenario menu acquired the lock; restart stm32-lab') from None
    if result is not None and result.returncode:
        print('  MTC launcher exited with status ' + str(result.returncode) + '.')
        print('  Review the saved run record before retrying.')
    available = {port.device for port in list_ports.comports()}
    if bridge.port not in available or not bridge.start(bridge.port):
        print('  Bridge unavailable; select r to reconnect before another scenario.')
    return result.returncode if result is not None else 1


def mtc_launcher_command(scenario, args, key, elf):
    if scenario[1] in ('mtc-landmark-unavailable', 'mtc-reconnect', 'mtc-coverage-reconnect',
                       'mtc-landmark-expired', 'mtc-landmark-corrupted'):
        raise ValueError('Server-pair cases require stm32-measure with pinned fixtures')
    landmark = scenario[1] == 'mtc-landmark'
    command = [sys.executable, str(ROOT / 'host/mtc_network_run.py'),
               '--group', scenario[2], '--elf', str(elf.resolve()),
               '--server-key', str(key.resolve()),
               '--board-wait', str(args.board_wait), '--baud', str(args.baud),
               '--attempt-timeout', str(args.attempt_timeout), '--run',
               '--profile', 'landmark' if landmark else 'standalone',
               '--mode12-verified' if landmark else '--mode8-verified']
    for option, value in (('--image', args.image or 'mt-tls-lab:local'),
                          ('--results', args.results), ('--port', args.port)):
        if value is not None:
            command += [option, str(value)]
    if args.verbose:
        command.append('--verbose')
    return command


def confirm_artifact_reset(artifacts):
    entries = artifact_entries(artifacts)
    section('DELETE GENERATED ARTIFACTS')
    field('Directory', artifacts)
    for name in entries:
        print('  ' + name)
    print('  Every listed entry is removed recursively: captures, run records,')
    print('  generated fixtures and image metadata, including historical runs.')
    print('  Source files, firmware builds and installed Docker images are untouched.')
    print('  The empty scenario-menu.lock is retained for safe locking.')
    answer = ask('  Type DELETE ARTIFACTS to stop the menu and delete them: ')
    return entries if answer == 'DELETE ARTIFACTS' else None


def reset_artifacts_without_board(artifacts):
    artifacts.mkdir(exist_ok=True)
    with (artifacts / 'scenario-menu.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print('Another scenario menu or MTC launcher is running; cleanup cancelled.')
            return 1
        entries = confirm_artifact_reset(artifacts)
        if entries is None:
            print('Cleanup cancelled.')
            return 0
        try:
            clear_artifacts(artifacts, entries)
        except (OSError, ValueError) as exc:
            print('Artifact cleanup incomplete: ' + str(exc))
            return 1
    print('Generated artifacts removed. Restart ./bin/stm32-lab for a new run.')
    return 0


def launch_mtc_network(scenario, args, bridge, lock, list_ports):
    if scenario[1] in ('mtc-landmark-unavailable', 'mtc-reconnect', 'mtc-coverage-reconnect',
                       'mtc-landmark-expired', 'mtc-landmark-corrupted'):
        choice = {'mtc-landmark-unavailable':14,'mtc-reconnect':15,'mtc-coverage-reconnect':16,
                  'mtc-landmark-expired':17,'mtc-landmark-corrupted':18}[scenario[1]]
        raise ValueError(f'Use stm32-measure --scenario-choice {choice} with a pinned signature bundle')
    landmark = scenario[1] == 'mtc-landmark'
    group = scenario[2]
    mtc_network_instructions('landmark' if landmark else 'standalone', group)
    gate = 'mode-12 PASS, build/flash mode 13' if landmark else 'mode-8 PASS, build/flash mode 9'
    if ask('  After ' + gate + '. [Enter] Continue / [b] Back: ').lower() == 'b':
        return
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
    command = mtc_launcher_command(scenario, args, key, elf)
    return run_mtc_launcher(command, bridge, lock, list_ports)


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
    parser.add_argument('--image', help='existing Docker image/tag; defaults to mt-tls-lab:local')
    parser.add_argument('--fixtures', type=Path, help='fixed X.509 fixture root; otherwise auto-select or create')
    parser.add_argument('--results', type=Path)
    parser.add_argument('--reset-artifacts', action='store_true',
                        help='delete generated artifacts after a typed confirmation; no board or Docker needed')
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
    if args.reset_artifacts:
        return reset_artifacts_without_board(ROOT / 'artifacts')
    if (not math.isfinite(args.board_wait) or not math.isfinite(args.attempt_timeout) or
            args.board_wait <= 0 or args.attempt_timeout <= 0 or args.baud <= 0):
        parser.error('waits must be finite and positive; baud must be positive')
    if args.fixtures:
        args.fixtures = args.fixtures.expanduser().resolve()
    if args.results:
        args.results = args.results.expanduser().resolve()
    image = args.image or 'mt-tls-lab:local'
    try:
        image_id = require_local_image(image)
    except ValueError as exc:
        print('Docker preflight failed: ' + str(exc), file=sys.stderr)
        print('No serial port, bridge, or campaign was started.', file=sys.stderr)
        return 1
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
    reset_entries = None
    reset_failed = False

    def interrupt(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    try:
        try:
            fixtures, created = ensure_suite(ROOT, args.fixtures)
        except (OSError, ValueError, RuntimeError, ImportError) as exc:
            section('X.509 FIXTURE SETUP UNAVAILABLE')
            print('  ' + str(exc))
            print('  X.509 scenarios will require a current suite; MTC tools remain available.')
        else:
            section('X.509 FIXTURES')
            field('Selected suite', fixtures)
            if created:
                print('  Generated a new private suite. Earlier fixtures were preserved.')
        field('Docker image', image)
        field('Docker image ID', image_id)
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
                print(f'    {number:2}  {scenario[0]}')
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
            print('     x  Delete generated artifacts and exit')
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
                launch_mtc_network(SCENARIOS[int(choice)-1], args, bridge, lock,
                                   list_ports)
            elif choice in ('14', '15'):
                print('  This paired-credential case runs through stm32-measure '
                      '--scenario-choice ' + choice + ' with a pinned signature bundle.')
                ask('  [Enter] Return to scenarios: ')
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
                print('This menu records UART/PCAP timing; external energy samples need separate acquisition.')
            elif choice == 'x':
                reset_entries = confirm_artifact_reset(artifacts)
                if reset_entries is not None:
                    break
            elif choice == 'r':
                bridge.stop()
                if not bridge.ensure(list_ports):
                    print('Bridge unavailable; select r to retry before running a scenario.')
            elif choice.isdigit() and 1 <= int(choice) <= len(SCENARIOS):
                try:
                    run_scenario(SCENARIOS[int(choice) - 1], args, session, bridge, list_ports)
                except (OSError, ValueError, RuntimeError, ImportError, KeyError,
                        subprocess.TimeoutExpired) as exc:
                    print('Scenario setup/execution error: ' + str(exc))
                    print('No client PASS is inferred. Review the saved logs before retrying.')
            else:
                print('Invalid selection.')
    except (KeyboardInterrupt, EOFError):
        print('\nStopping menu-owned processes.')
    finally:
        try:
            bridge.stop()
            if reset_entries is not None:
                try:
                    clear_artifacts(artifacts, reset_entries)
                except (OSError, ValueError) as exc:
                    print('Artifact cleanup incomplete: ' + str(exc))
                    reset_failed = True
                else:
                    print('Generated artifacts removed. Restart ./bin/stm32-lab for a new run.')
        finally:
            lock.close()
    return 1 if reset_failed else 0


if __name__ == '__main__':
    sys.exit(main())
